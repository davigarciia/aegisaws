# AWS Protection Essential — Blueprint do Projeto (v0.1)

Ferramenta CLI *open source* escrita em **Python** para auditoria rápida e objetiva dos controles essenciais de segurança em contas AWS.

---

## 1. Visão do Produto & Estratégia (Gratuito vs. Pago)

Para ganhar tração na comunidade e construir autoridade técnica, a estratégia recomendada é **Open Core / Freemium**:

* **Núcleo Open Source (GitHub — Licença Apache 2.0 ou MIT):**
  * CLI de auditoria essencial (`read-only`).
  * Checagens de alto impacto e baixo falso positivo (IAM, S3, Security Groups, CloudTrail, Backups/Snapshots).
  * Saída limpa no terminal, JSON e Markdown.
  * Suporte nativo a CI/CD (*exit codes* configuráveis).
* **Evolução Comercial (Futuro — Pro / Enterprise / Consultoria):**
  * Monitoramento contínuo de *drift* e alertas agendados.
  * Visão consolidada *multi-account* (AWS Organizations).
  * *Auto-remediation* guiada / playbooks automatizados.
  * Relatórios executivos de conformidade e implantação assistida.

---

## 2. Arquitetura & Princípios Técnicos

* **Linguagem:** Python 3.11+
* **SDK Oficial:** `boto3`
* **Autenticação Segura:** Usa exclusivamente a cadeia padrão de credenciais da AWS (`AWS_PROFILE`, variáveis de ambiente, IAM Identity Center / SSO, *IAM Roles* em EC2/ECS/GitHub Actions). **Nunca** solicita chaves fixas no código.
* **Privilégio Mínimo:** Operação estritamente *read-only* no núcleo gratuito (compatível com a policy gerenciada `SecurityAudit` ou permissões mínimas granulares).
* **Testabilidade:** Testes unitários locais com `pytest` e `moto` (simulando APIs da AWS sem custo e sem depender de conta ativa).

---

## 3. Estrutura de Pastas do Repositório

```text
aws-protection-essential/
├── pyproject.toml
├── README.md
├── LICENSE
├── Dockerfile
├── .gitignore
├── .github/
│   └── workflows/
│       └── ci.yml
├── src/
│   └── aws_protection_essential/
│       ├── __init__.py
│       ├── cli.py
│       ├── session.py
│       ├── models.py
│       ├── reporter.py
│       └── checks/
│           ├── __init__.py
│           ├── iam.py
│           ├── s3.py
│           ├── network.py
│           └── logging_backup.py
└── tests/
    ├── __init__.py
    ├── test_iam.py
    └── test_s3.py
```

---

## 4. Escopo das Primeiras 10 Checagens (v0.1)

| ID | Serviço | Regra / Verificação | Severidade |
| :--- | :--- | :--- | :--- |
| `IAM-001` | IAM | Conta *root* sem MFA habilitado | `CRITICAL` |
| `IAM-002` | IAM | *Access keys* ativas sem rotação há mais de 90 dias | `HIGH` |
| `IAM-003` | IAM | Usuários IAM com *access key* ativa e sem uso recente | `MEDIUM` |
| `IAM-004` | IAM | Políticas gerenciadas pelo cliente com `*` em *Action* e *Resource* | `HIGH` |
| `S3-001` | S3 | *Bucket* sem *Block Public Access* completo habilitado | `CRITICAL` |
| `S3-002` | S3 | *Bucket* sem criptografia padrão configurada | `MEDIUM` |
| `NET-001` | EC2 / VPC | *Security Group* aberto para `0.0.0.0/0` ou `::/0` nas portas `22` (SSH) ou `3389` (RDP) | `CRITICAL` |
| `NET-002` | EC2 / VPC | *Security Group* aberto para `0.0.0.0/0` em portas de bancos (`3306`, `5432`, `1433`, `27017`) | `CRITICAL` |
| `LOG-001` | CloudTrail | Nenhuma trilha ativa na região/conta ou validação de integridade desabilitada | `HIGH` |
| `BAK-001` | EC2 / RDS | *Snapshots* públicos de EBS/RDS ou ausência de planos ativos no AWS Backup | `HIGH` |

---

## 5. Contrato Padrão dos Achados (`models.py`)

Todas as checagens devem retornar objetos estruturados seguindo um único padrão para facilitar relatórios em terminal, JSON, Markdown e integrações futuras:

```python
from dataclasses import dataclass, asdict
from enum import Enum


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class Status(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    WARN = "WARN"


@dataclass
class Finding:
    check_id: str
    title: str
    service: str
    severity: Severity
    status: Status
    resource: str
    region: str
    details: str
    recommendation: str

    def to_dict(self) -> dict:
        data = asdict(self)
        data["severity"] = self.severity.value
        data["status"] = self.status.value
        return data
```

---

## 6. Gerenciamento de Sessão AWS (`session.py`)

```python
import boto3
from botocore.config import Config


def create_aws_session(profile: str | None = None, region: str | None = None) -> boto3.Session:
    return boto3.Session(profile_name=profile, region_name=region)


def get_boto_config() -> Config:
    return Config(
        retries={"max_attempts": 5, "mode": "standard"},
        connect_timeout=5,
        read_timeout=15,
    )


def get_account_id(session: boto3.Session) -> str:
    sts = session.client("sts", config=get_boto_config())
    return sts.get_caller_identity()["Account"]
```

---

## 7. Exemplo de Checagens Iniciais

### `checks/iam.py` (`IAM-001` e `IAM-002`)

```python
from datetime import datetime, timezone
import boto3
from aws_protection_essential.models import Finding, Severity, Status
from aws_protection_essential.session import get_boto_config


def run_iam_checks(session: boto3.Session, account_id: str) -> list[Finding]:
    iam = session.client("iam", config=get_boto_config())
    findings: list[Finding] = []

    # IAM-001: Root MFA
    summary = iam.get_account_summary()["SummaryMap"]
    root_mfa_enabled = summary.get("AccountMFAEnabled", 0) == 1
    findings.append(
        Finding(
            check_id="IAM-001",
            title="Root account MFA enabled",
            service="iam",
            severity=Severity.CRITICAL,
            status=Status.PASS if root_mfa_enabled else Status.FAIL,
            resource=f"arn:aws:iam::{account_id}:root",
            region="global",
            details="MFA is enabled on root account." if root_mfa_enabled else "Root account does not have MFA enabled.",
            recommendation="Enable hardware or virtual MFA on the AWS root account immediately.",
        )
    )

    # IAM-002: Access keys older than 90 days
    paginator = iam.get_paginator("list_users")
    now = datetime.now(timezone.utc)

    for page in paginator.paginate():
        for user in page["Users"]:
            username = user["UserName"]
            keys = iam.list_access_keys(UserName=username)["AccessKeyMetadata"]
            for key in keys:
                if key["Status"] != "Active":
                    continue
                age_days = (now - key["CreateDate"]).days
                is_old = age_days > 90
                findings.append(
                    Finding(
                        check_id="IAM-002",
                        title="IAM user access key rotation (<= 90 days)",
                        service="iam",
                        severity=Severity.HIGH,
                        status=Status.FAIL if is_old else Status.PASS,
                        resource=f"user/{username} ({key['AccessKeyId']})",
                        region="global",
                        details=f"Active access key age is {age_days} days.",
                        recommendation="Rotate IAM access keys every 90 days or migrate workloads to IAM Roles / SSO.",
                    )
                )

    return findings
```

### `checks/s3.py` (`S3-001`)

```python
import boto3
from botocore.exceptions import ClientError
from aws_protection_essential.models import Finding, Severity, Status
from aws_protection_essential.session import get_boto_config


def run_s3_checks(session: boto3.Session) -> list[Finding]:
    s3 = session.client("s3", config=get_boto_config())
    findings: list[Finding] = []
    buckets = s3.list_buckets().get("Buckets", [])

    for bucket in buckets:
        name = bucket["Name"]
        try:
            pab = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
            fully_blocked = all([
                pab.get("BlockPublicAcls", False),
                pab.get("IgnorePublicAcls", False),
                pab.get("BlockPublicPolicy", False),
                pab.get("RestrictPublicBuckets", False),
            ])
        except ClientError as exc:
            error_code = exc.response.get("Error", {}).get("Code", "")
            if error_code == "NoSuchPublicAccessBlockConfiguration":
                fully_blocked = False
            else:
                findings.append(
                    Finding(
                        check_id="S3-001",
                        title="S3 Bucket Block Public Access enabled",
                        service="s3",
                        severity=Severity.CRITICAL,
                        status=Status.WARN,
                        resource=f"arn:aws:s3:::{name}",
                        region="global",
                        details=f"Could not inspect bucket public access block ({error_code}).",
                        recommendation="Ensure scanner role has s3:GetBucketPublicAccessBlock permission.",
                    )
                )
                continue

        findings.append(
            Finding(
                check_id="S3-001",
                title="S3 Bucket Block Public Access enabled",
                service="s3",
                severity=Severity.CRITICAL,
                status=Status.PASS if fully_blocked else Status.FAIL,
                resource=f"arn:aws:s3:::{name}",
                region="global",
                details="All 4 Block Public Access settings are enabled." if fully_blocked else "Bucket does not block all public access settings.",
                recommendation="Enable all four S3 Block Public Access settings unless public hosting is strictly intentional.",
            )
        )

    return findings
```

---

## 8. Configuração do Projeto (`pyproject.toml`)

```toml
[build-system]
requires = ["setuptools>=68.0"]
build-backend = "setuptools.build_meta"

[project]
name = "aws-protection-essential"
version = "0.1.0"
description = "Essential security posture checks for AWS accounts."
readme = "README.md"
requires-python = ">=3.11"
license = { text = "Apache-2.0" }
dependencies = [
    "boto3>=1.34.0",
    "rich>=13.7.0",
]

[project.optional-dependencies]
dev = [
    "pytest>=8.0.0",
    "moto[iam,s3,ec2,sts]>=5.0.0",
    "ruff>=0.4.0",
]

[project.scripts]
aws-protect = "aws_protection_essential.cli:main"

[tool.setuptools.packages.find]
where = ["src"]
```

---

## 9. Comandos para Iniciar no VS Code

```bash
# 1. Criar pasta e entrar no projeto
mkdir aws-protection-essential && cd aws-protection-essential

# 2. Criar ambiente virtual e ativar
python -m venv .venv
source .venv/bin/activate  # Linux/macOS
# .venv\Scripts\activate   # Windows PowerShell

# 3. Instalar em modo editável com dependências de dev
pip install -e ".[dev]"

# 4. Abrir no VS Code
code .
```

---

## 10. Checklist de Lançamento no GitHub (v0.1)

- [ ] Implementar `cli.py` com flags `--profile`, `--regions`, `--format (table|json|md)` e `--fail-on`.
- [ ] Completar checagens `S3-002`, `NET-001`, `NET-002`, `LOG-001` e `BAK-001`.
- [ ] Adicionar testes unitários com `moto` cobrindo cenários `PASS` e `FAIL`.
- [ ] Criar `README.md` com gif/print do terminal, política IAM mínima de leitura e exemplo de GitHub Action.
- [ ] Configurar `.github/workflows/ci.yml` rodando `ruff` e `pytest` a cada push/PR.
- [ ] Publicar release `v0.1.0` e compartilhar com a comunidade.