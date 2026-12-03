# File Integrity Monitor (FIM)

Ferramenta defensiva em **Python** para monitoramento de integridade de arquivos usando hashes criptográficos **SHA-256**, permitindo criar uma linha de base (*baseline*) confiável e detectar posteriormente arquivos **modificados**, **adicionados** ou **removidos**.

> **Garantia de somente leitura:** A ferramenta apenas lê os arquivos monitorados para cálculo de hash SHA-256. **Nunca modifica nem exclui arquivos monitorados.**

---

## Captura de Tela

![File Integrity Monitor Drift Report](docs/screenshots/fim-drift-report.png)

---

## Funcionalidades

- **Criação de inventário (baseline)** de um diretório escolhido pelo usuário com hash **SHA-256**, tamanho e timestamp UTC.
- **Leitura em streaming (blocos de 64 KB)** para calcular SHA-256 de arquivos grandes sem esgotar memória.
- **Detecção de alterações** comparando o estado atual com a referência salva:
  - Arquivos **modificados** (divergência de SHA-256)
  - Arquivos **adicionados**
  - Arquivos **removidos**
- **Exclusão configurável de diretórios** (`--ignore`), além de exclusões padrão seguras (`.git`, `__pycache__`, `.venv`, `node_modules`).
- **Relatório organizado no terminal** via `rich` + **exportação em JSON**.

---

## Instalação

```bash
git clone https://github.com/luansoyer-png/file-integrity-monitor.git
cd file-integrity-monitor
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

---

## Execução

### 1. Criar linha de base (baseline)

```bash
python main.py init sample_monitored_dir --baseline baselines/demo.json --ignore cache
```

### 2. Verificar integridade contra o baseline

```bash
python main.py check sample_monitored_dir --baseline baselines/demo.json --json-out reports/fim_report.json
```

---

## Testes Automatizados

```bash
pytest -v
```

---

## Limitações Conhecidas

- Opera por verificação sob demanda (*snapshot* / agendamento externo), não utilizando hooks de kernel em tempo real (como `inotify`/`auditd`).
- Não assina criptograficamente o arquivo JSON de baseline (em produção, o baseline deve ser armazenado em local somente leitura ou assinado via HMAC/GPG).
- Não monitora metadados de permissões POSIX/ACL ou proprietário do arquivo.

---

## Melhorias Futuras

- Assinatura HMAC/Ed25519 do arquivo de baseline para detectar adulteração da própria referência.
- Modo *watch* contínuo com alertas em tempo real.
- Monitoramento opcional de permissões de arquivo e integração com alertas SIEM/Webhook.

---

## Licença

MIT — consulte [LICENSE](LICENSE).
