# UMBRASINT

**EVERY SHADOW LEAVES A TRACE.**

**Languages:** [English](#umbrasint) | [Português (Brasil)](#pt-br)

UMBRASINT is a local-first, CLI-first, evidence-driven open-source intelligence framework. It collects data only from legitimate public sources and files explicitly supplied by the user. External providers and API keys are optional.

> **Development status:** Alpha (pre-release `0.2.0rc2`). Core behavior is tested locally; platform support claims are limited to environments validated in the repository's CI. For `0.2.0rc2`, the executed environment was Fedora Linux 45 with Python 3.15.2; Termux, Docker/Compose, and the CI OS matrix were not executed in that validation. See [docs/compatibility.md](docs/compatibility.md). Live provider availability and provider terms can change.

## Features

- CLI-first workflows for domains, DNS, IPs, ASNs, CVEs, usernames, email addresses, phone numbers, file hashes, URLs, public web archives, organizations, certificates, subdomains, and local file metadata.
- Universal indicator detection: `umbra investigate <indicator>` selects the module and normalizes the target before any query.
- SQLite-only storage with evidence provenance, provider runs, correlation, and append-only re-runs.
- Additive schema migrations (v1 → v3), evidence fingerprint deduplication, analyst notes, administrative audit trail, and provider health derived from real local runs.
- JSON, CSV, Markdown, PDF, and self-contained HTML reports. The PDF text layer is verified by tests, not only by its magic bytes.
- Bounded execution: per-provider and global investigation timeouts, explicit `timed_out`/`partial_timeout` statuses, cancellation, and persisted duration, retry count, and cause.
- Evidence-backed graph export: every edge references stored evidence and is classified as `confirmed` or `hypothesis`.
- Timeline and pivot suggestions derived from stored evidence, plus entity resolution (exact vs. related) and investigation comparison.
- Strict SSRF defenses, secret redaction, explicit consent for active-submission providers, per-IP rate limiting, authentication lockout, and restrictive CORS.
- Optional dark local web console sharing the same core; never starts automatically.
- Docker image, Compose file, and a non-root user installer for Debian, Fedora, Arch, macOS, and Termux. The Docker/Compose path and Termux were **not** validated in the `0.2.0rc2` validation; see [docs/compatibility.md](docs/compatibility.md).
- Optional, explicitly enabled Python plugin API.

## Installation

Python 3.11 or newer is required.

```bash
git clone https://github.com/NeoFuson/-UMBRASINT.git umbrasint
cd umbrasint
python -m venv .venv
. .venv/bin/activate          # Windows: .venv\Scripts\activate
python -m pip install -e .
umbra init
umbra doctor
```

Optional extras:

```bash
python -m pip install -e '.[web]'              # local web console
python -m pip install -e '.[metadata]'         # image/PDF metadata
python -m pip install -e '.[phone]'            # offline phone-number metadata
python -m pip install -e '.[keyring]'          # OS credential manager
python -m pip install -e '.[dev,web,metadata]' # development
```

See [docs/installation.md](docs/installation.md) and [docs/termux.md](docs/termux.md).

### One-command installer

```bash
./scripts/install.sh              # web, metadata, and phone extras
./scripts/install.sh --minimal    # core CLI only
```

The installer creates an isolated virtual environment under
`${XDG_DATA_HOME:-~/.local/share}/umbrasint/venv`, installs this checkout, and
links `umbra` into `~/.local/bin`. It never uses `sudo`, edits shell profiles, or
deletes existing data.

### Docker

```bash
cp .env.example .env
# set UMBRA_WEB_TOKEN to a long random value
docker compose up --build
# open http://127.0.0.1:8787/
```

The Compose port is published on `127.0.0.1` only and state is kept in the
`umbrasint-data` volume. One-shot CLI runs use the same image:

```bash
docker run --rm -v umbrasint-data:/data umbrasint:local umbra domain example.com --local-only
```

## Quick start

```bash
umbra domain example.com
umbra dns example.com
umbra ip 1.1.1.1
umbra asn AS15169
umbra cve CVE-2024-3094
umbra username octocat
umbra email analyst@example.com
umbra phone +14155550100
umbra hash 44d88612fea8a8f36de82e1278abb02f
umbra url https://example.com/
umbra scan web https://example.com
umbra certificate example.com
umbra subdomain example.com
umbra investigate 1.1.1.1
umbra report --latest --format pdf
umbra investigations list
umbra investigations show latest
umbra investigations compare latest <id>
umbra report --latest --format html
umbra graph --investigation latest --output graph.json
```

`--local-only` disables all network collection, including DNS and provider queries. Use `--provider <name>` to restrict a run and `--consent-external` only when you intentionally allow an active-submission provider.

Every investigation stores structured evidence locally with its provider, collection timestamp, provenance, verification status, and documented confidence class. DNS and registration observations are not identity claims. Provider reputation is not proof of malicious behavior, and matching usernames are not proof that accounts belong to the same person.

## Web console

```bash
python -m pip install -e '.[web]'
umbra web                 # http://127.0.0.1:8787/
umbra web --open          # open the local UI
```

The console binds to loopback by default. Non-loopback binds require `--allow-remote` and a bearer token; see [docs/api.md](docs/api.md) and [docs/security.md](docs/security.md). Do not expose it directly to the internet.

The console is a static, self-contained interface served by the local backend. It provides a universal indicator command bar, a guided module/target form, advanced provider overrides, searchable case history, an executive overview, filtered evidence and entity explorers, a canvas relationship graph, timeline and analyst-note tabs, pivot suggestions, entity resolution, provider-run diagnostics, and HTML/PDF/Markdown/JSON/CSV export buttons. It loads no CDN assets, fonts, analytics, or third-party scripts, and it never uploads case data. Run progress comes from the backend job endpoint and counts completed providers; the interface never invents percentages or results.

Run jobs (`POST /api/runs`) are process-local: they are not stored in SQLite and their progress is lost when the server restarts. A run interrupted by a restart is not reported as completed; only successfully finished investigations are persisted. Follow durable results through the investigation endpoints.

## Configuration and privacy

```bash
umbra config
umbra config profile lite
umbra sources list
umbra sources info virustotal
umbra sources enable otx
umbra config set-key otx
umbra plugins list
```

Configuration uses TOML in a platform-appropriate user directory. API keys are never written to investigation SQLite records. The credential backend is an OS keyring when available, an environment variable, or a local `0600` file with an explicit warning. Set `privacy.local_only = true` to disable third-party queries globally.

URL and file investigations never upload local files automatically. External URL submissions require explicit consent. VirusTotal queries may cause indicators to be scanned or shared; urlscan submissions default to private and are never polled automatically.

## Development

```bash
python -m pip install -e '.[dev,web,metadata]'
ruff format src tests
ruff check src tests
python -m pytest -q
python -m mypy src
```

The default suite is offline and never contacts public network services. Live provider verification is manual; the `live` marker is reserved for optional tests and currently selects nothing. See [docs/development.md](docs/development.md) and [CONTRIBUTING.md](CONTRIBUTING.md).

## Documentation

- [Architecture](docs/architecture.md)
- [Compatibility and validation status](docs/compatibility.md)
- [Installation](docs/installation.md)
- [Modules](docs/modules.md)
- [Providers](docs/providers.md)
- [Security](docs/security.md)
- [Local API](docs/api.md)
- [Termux](docs/termux.md)
- [Development](docs/development.md)

## License

MIT. See [LICENSE](LICENSE).

<a id="pt-br"></a>

## Português (Brasil)

**CADA SOMBRA DEIXA UM RASTRO.**

O UMBRASINT é uma plataforma de inteligência de fontes abertas (OSINT), orientada por evidências, que prioriza o uso local e a linha de comando. Ela coleta dados somente de fontes públicas legítimas e de arquivos fornecidos explicitamente pelo usuário. Provedores externos e chaves de API são opcionais.

> **Estado do desenvolvimento:** Alpha (pré-release `0.2.0rc2`). O comportamento principal foi testado localmente; as declarações de suporte a plataformas se limitam aos ambientes validados no CI do repositório. Na validação da versão `0.2.0rc2`, o ambiente utilizado foi Fedora Linux 45 com Python 3.15.2; Termux, Docker/Compose e a matriz de sistemas operacionais do CI não foram executados. Consulte [docs/compatibility.md](docs/compatibility.md). A disponibilidade de provedores em tempo real e os termos de uso podem mudar.

### Recursos

- Fluxos de trabalho pela CLI para domínios, DNS, IPs, ASNs, CVEs, nomes de usuário, endereços de e-mail, telefones, hashes de arquivos, URLs, arquivos da web públicos, organizações, certificados, subdomínios e metadados de arquivos locais.
- Detecção universal de indicadores: `umbra investigate <indicador>` seleciona o módulo e normaliza o alvo antes de qualquer consulta.
- Armazenamento exclusivo em SQLite, com proveniência das evidências, execuções de provedores, correlação e reexecuções somente aditivas.
- Migrações aditivas de esquema (v1 → v3), deduplicação por impressão digital de evidências, notas de analistas, trilha de auditoria administrativa e estado dos provedores derivado de execuções locais reais.
- Relatórios em JSON, CSV, Markdown, PDF e HTML autocontido. A camada de texto do PDF é verificada por testes, não apenas por seus bytes mágicos.
- Execução limitada: timeouts por provedor e por investigação, estados explícitos `timed_out`/`partial_timeout`, cancelamento e persistência de duração, tentativas e causa.
- Exportação de grafos baseada em evidências: cada aresta referencia evidências armazenadas e é classificada como `confirmed` (confirmada) ou `hypothesis` (hipótese).
- Sugestões de linha do tempo e pivôs derivadas das evidências armazenadas, além de resolução de entidades (exata vs. relacionada) e comparação de investigações.
- Proteções rigorosas contra SSRF, redação de segredos, consentimento explícito para provedores que enviam dados ativamente, limitação de requisições por IP, bloqueio após falhas de autenticação e CORS restritivo.
- Console web local opcional, compartilhando o mesmo núcleo; nunca é iniciado automaticamente.
- Imagem Docker, arquivo Compose e instalador para usuário sem privilégios para Debian, Fedora, Arch, macOS e Termux. O fluxo Docker/Compose e o Termux **não** foram validados na validação da versão `0.2.0rc2`; consulte [docs/compatibility.md](docs/compatibility.md).
- API opcional de plugins Python, habilitada explicitamente.

### Instalação

É necessário ter Python 3.11 ou superior.

```bash
git clone https://github.com/NeoFuson/-UMBRASINT.git umbrasint
cd umbrasint
python -m venv .venv
. .venv/bin/activate          # Windows: .venv\Scripts\activate
python -m pip install -e .
umbra init
umbra doctor
```

Extras opcionais:

```bash
python -m pip install -e '.[web]'              # console web local
python -m pip install -e '.[metadata]'         # metadados de imagens/PDFs
python -m pip install -e '.[phone]'            # metadados offline de números de telefone
python -m pip install -e '.[keyring]'          # gerenciador de credenciais do sistema operacional
python -m pip install -e '.[dev,web,metadata]' # desenvolvimento
```

Consulte [docs/installation.md](docs/installation.md) e [docs/termux.md](docs/termux.md).

#### Instalador de um comando

```bash
./scripts/install.sh              # extras web, metadados e telefone
./scripts/install.sh --minimal    # somente a CLI principal
```

O instalador cria um ambiente virtual isolado em
`${XDG_DATA_HOME:-~/.local/share}/umbrasint/venv`, instala este checkout e
cria um link para `umbra` em `~/.local/bin`. Ele nunca usa `sudo`, altera
perfis do shell ou exclui dados existentes.

#### Docker

```bash
cp .env.example .env
# defina UMBRA_WEB_TOKEN com um valor aleatório longo
docker compose up --build
# abra http://127.0.0.1:8787/
```

A porta do Compose é publicada somente em `127.0.0.1`, e os dados de estado
são mantidos no volume `umbrasint-data`. Execuções pontuais da CLI usam a
mesma imagem:

```bash
docker run --rm -v umbrasint-data:/data umbrasint:local umbra domain example.com --local-only
```

### Início rápido

```bash
umbra domain example.com
umbra dns example.com
umbra ip 1.1.1.1
umbra asn AS15169
umbra cve CVE-2024-3094
umbra username octocat
umbra email analyst@example.com
umbra phone +14155550100
umbra hash 44d88612fea8a8f36de82e1278abb02f
umbra url https://example.com/
umbra scan web https://example.com
umbra certificate example.com
umbra subdomain example.com
umbra investigate 1.1.1.1
umbra report --latest --format pdf
umbra investigations list
umbra investigations show latest
umbra investigations compare latest <id>
umbra report --latest --format html
umbra graph --investigation latest --output graph.json
```

`--local-only` desativa toda a coleta pela rede, incluindo DNS e consultas a provedores. Use `--provider <nome>` para restringir uma execução e `--consent-external` somente quando quiser permitir intencionalmente o envio ativo de dados a um provedor.

Cada investigação armazena evidências estruturadas localmente, incluindo provedor, horário da coleta, proveniência, estado da verificação e classe de confiança documentada. Observações de DNS e registro não são afirmações de identidade. A reputação de um provedor não comprova comportamento malicioso, e nomes de usuário correspondentes não comprovam que contas pertençam à mesma pessoa.

### Console web

```bash
python -m pip install -e '.[web]'
umbra web                 # http://127.0.0.1:8787/
umbra web --open          # abre a interface local
```

Por padrão, o console aceita conexões somente pelo loopback. Conexões por outros endereços exigem `--allow-remote` e um token bearer; consulte [docs/api.md](docs/api.md) e [docs/security.md](docs/security.md). Não o exponha diretamente à internet.

O console é uma interface estática e autocontida, servida pelo backend local. Ele oferece uma barra de comandos para indicadores, um formulário guiado de módulo/alvo, substituições avançadas de provedores, histórico de casos pesquisável, visão geral executiva, exploradores de evidências e entidades com filtros, grafo de relacionamentos em canvas, abas de linha do tempo e notas de analistas, sugestões de pivôs, resolução de entidades e botões para exportar em HTML/PDF/Markdown/JSON/CSV. Não carrega recursos de CDN, fontes, ferramentas de análise ou scripts de terceiros, e nunca envia dados dos casos para fora da máquina. O progresso das execuções vem do endpoint de tarefas do backend e contabiliza provedores concluídos; a interface nunca inventa porcentagens ou resultados.

As tarefas de execução (`POST /api/runs`) são mantidas somente no processo: não são armazenadas no SQLite e seu progresso se perde quando o servidor reinicia. Uma execução interrompida por uma reinicialização não é informada como concluída; somente investigações finalizadas com sucesso são persistidas. Consulte os resultados duráveis pelos endpoints de investigação.

### Configuração e privacidade

```bash
umbra config
umbra config profile lite
umbra sources list
umbra sources info virustotal
umbra sources enable otx
umbra config set-key otx
umbra plugins list
```

A configuração usa TOML em um diretório apropriado ao sistema operacional do usuário. Chaves de API nunca são gravadas nos registros SQLite das investigações. As credenciais são armazenadas no chaveiro do sistema operacional quando disponível, em uma variável de ambiente ou em um arquivo local com permissões `0600` e um aviso explícito. Defina `privacy.local_only = true` para desativar globalmente consultas a terceiros.

Investigações de URLs e arquivos nunca enviam arquivos locais automaticamente. O envio externo de URLs exige consentimento explícito. Consultas ao VirusTotal podem fazer com que indicadores sejam analisados ou compartilhados; os envios ao urlscan são privados por padrão e nunca são consultados automaticamente depois do envio.

### Desenvolvimento

```bash
python -m pip install -e '.[dev,web,metadata]'
ruff format src tests
ruff check src tests
python -m pytest -q
python -m mypy src
```

A suíte padrão funciona offline e nunca acessa serviços públicos pela rede. A verificação de provedores em tempo real é manual; o marcador `live` é reservado para testes opcionais e, atualmente, não seleciona nenhum teste. Consulte [docs/development.md](docs/development.md) e [CONTRIBUTING.md](CONTRIBUTING.md).

### Documentação

- [Arquitetura](docs/architecture.md)
- [Compatibilidade e estado da validação](docs/compatibility.md)
- [Instalação](docs/installation.md)
- [Módulos](docs/modules.md)
- [Provedores](docs/providers.md)
- [Segurança](docs/security.md)
- [API local](docs/api.md)
- [Termux](docs/termux.md)
- [Desenvolvimento](docs/development.md)

### Licença

MIT. Consulte [LICENSE](LICENSE).
