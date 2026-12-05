from __future__ import annotations

from typing import Any, ClassVar

from umbrasint.core.exceptions import ConfigurationError, ValidationError
from umbrasint.core.models import DataOrigin, ModuleResult, Target, VerificationStatus
from umbrasint.evidence import EvidenceFactory
from umbrasint.modules.base import BaseModule, ModuleContext


def _lib() -> Any:
    try:
        import phonenumbers
    except ImportError as exc:  # pragma: no cover - optional dependency path
        raise ConfigurationError(
            "Phone metadata requires the optional 'phonenumbers' package",
            hint="Install it with: pip install 'umbrasint[phone]'",
        ) from exc
    return phonenumbers


class PhoneModule(BaseModule):
    """Offline E.164 parsing and libphonenumber metadata; never a live HLR probe."""

    name = "phone"
    target_type = "phone"
    default_providers: ClassVar[list[str]] = []

    def normalize(self, target: str) -> str:
        phonenumbers = _lib()
        candidate = target.strip()
        if not candidate:
            raise ValidationError("Enter a phone number in international format")
        if not candidate.startswith("+"):
            raise ValidationError(
                "Phone numbers must use international E.164 format and begin with +",
                hint="Example: +14155550100",
            )
        try:
            parsed = phonenumbers.parse(candidate, None)
        except phonenumbers.NumberParseException as exc:
            raise ValidationError("Phone number could not be parsed") from exc
        if not phonenumbers.is_possible_number(parsed):
            raise ValidationError("Phone number is not a possible international number")
        return phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)

    async def investigate(self, target: Target, context: ModuleContext) -> ModuleResult:
        phonenumbers = _lib()
        from phonenumbers import carrier as carrier_lookup
        from phonenumbers import timezone as timezone_lookup

        result = ModuleResult(module=self.name, target=target)
        parsed = phonenumbers.parse(target.value, None)
        region = phonenumbers.region_code_for_number(parsed)
        carrier = carrier_lookup.name_for_number(parsed, "en") or None
        number_type = phonenumbers.number_type(parsed)
        type_name = phonenumbers.PhoneNumberType.to_string(number_type).lower()
        time_zones = list(timezone_lookup.time_zones_for_number(parsed))
        valid = phonenumbers.is_valid_number(parsed)
        possible = phonenumbers.is_possible_number(parsed)

        factory = EvidenceFactory()
        result.evidence.append(
            factory.create(
                entity_type="phone",
                entity_value=target.value,
                data_type="phone_number",
                value={
                    "e164": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164),
                    "international": phonenumbers.format_number(
                        parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL
                    ),
                    "national": phonenumbers.format_number(
                        parsed, phonenumbers.PhoneNumberFormat.NATIONAL
                    ),
                    "rfc3966": phonenumbers.format_number(
                        parsed, phonenumbers.PhoneNumberFormat.RFC3966
                    ),
                    "country_code": parsed.country_code,
                    "national_number": parsed.national_number,
                    "region": region,
                    "valid": valid,
                    "possible": possible,
                    "line_type": type_name,
                },
                source="libphonenumber_offline_metadata",
                provider="local",
                confidence_rule="local_file",
                verification_status=VerificationStatus.USER_PROVIDED,
                data_origin=DataOrigin.USER_PROVIDED,
                metadata={
                    "formatting_source": "libphonenumber",
                    "live_hlr_lookup": False,
                    "ownership_claim": False,
                },
            )
        )
        result.evidence.append(
            factory.create(
                entity_type="phone",
                entity_value=target.value,
                data_type="phone_carrier_metadata",
                value={
                    "region": region,
                    "carrier": carrier,
                    "line_type": type_name,
                    "time_zones": time_zones,
                },
                source="libphonenumber_offline_metadata",
                provider="local",
                confidence_rule="provider_report",
                verification_status=VerificationStatus.EXTERNALLY_REPORTED,
                data_origin=DataOrigin.EXTERNAL_PROVIDER,
                metadata={
                    "offline_dataset": True,
                    "live_hlr_lookup": False,
                    "carrier_may_be_stale": True,
                    "ownership_claim": False,
                },
            )
        )
        result.limitations.extend(
            [
                "Carrier and line type come from the offline libphonenumber dataset, not a live HLR or portability lookup.",
                "A phone number is not proof of identity, ownership, or current location.",
                "No call, message, mailbox access, or real-time location tracking is performed.",
            ]
        )
        return result
