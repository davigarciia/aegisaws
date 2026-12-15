# Aegis

🇺🇸 [English](README.md) · 🇧🇷 Português

Ferramenta de linha de comando, open source, que audita os controles essenciais de segurança de uma conta AWS. É **somente leitura**: nunca altera nada na conta.

```text
$ aegis --fail-on high
AWS account 123456789012 | regions: us-east-1
┌────────┬──────────┬─────────┬───────────┬────────────────────────────────┬────────────────────────────────┐
│ Status │ Severity │ Check   │ Region    │ Resource                       │ Details                        │
├────────┼──────────┼─────────┼───────────┼────────────────────────────────┼────────────────────────────────┤
│ FAIL   │ CRITICAL │ IAM-001 │ global    │ arn:aws:iam::123456789012:root │ Root account does not have MFA │
│        │          │         │           │                                │ enabled.                       │
├────────┼──────────┼─────────┼───────────┼────────────────────────────────┼────────────────────────────────┤
│ FAIL   │ CRITICAL │ NET-001 │ us-east-1 │ sg-1039a4c46413b730e (bastion) │ Open to the internet on: 22    │
│        │          │         │           │                                │ (SSH).                         │
├────────┼──────────┼─────────┼───────────┼────────────────────────────────┼────────────────────────────────┤
│ FAIL   │ CRITICAL │ S3-001  │ global    │ arn:aws:s3:::acme-site         │ Settings not enabled:          │
│        │          │         │           │                                │ BlockPublicAcls,               │
│        │          │         │           │                                │ BlockPublicPolicy,             │
│        │          │         │           │                                │ IgnorePublicAcls,              │
│        │          │         │           │                                │ RestrictPublicBuckets.         │
├────────┼──────────┼─────────┼───────────┼────────────────────────────────┼────────────────────────────────┤
│ FAIL   │ HIGH     │ IAM-004 │ global    │ arn:aws:iam::123456789012:poli │ Policy allows Action '*' on    │
│        │          │         │           │ cy/legacy-admin                │ Resource '*'.                  │
├────────┼──────────┼─────────┼───────────┼────────────────────────────────┼────────────────────────────────┤
│ FAIL   │ HIGH     │ LOG-001 │ us-east-1 │ account/123456789012           │ No active trail covers this    │
│        │          │         │           │                                │ region.                        │
├────────┼──────────┼─────────┼───────────┼────────────────────────────────┼────────────────────────────────┤
│ FAIL   │ MEDIUM   │ S3-002  │ global    │ arn:aws:s3:::acme-site         │ Bucket has no default          │
│        │          │         │           │                                │ encryption configured.         │
└────────┴──────────┴─────────┴───────────┴────────────────────────────────┴────────────────────────────────┘
Recommendations:
  IAM-001: Enable hardware or virtual MFA on the AWS root account immediately.
  NET-001: Restrict SSH/RDP to trusted CIDRs, or use SSM Session Manager and remove the rule.
  S3-001: Enable all four S3 Block Public Access settings unless public hosting is strictly intentional.
  IAM-004: Replace the wildcard statement with only the actions and resources the workload needs.
  LOG-001: Enable a multi-region CloudTrail trail with log file validation.
  S3-002: Configure default encryption (SSE-S3 or SSE-KMS) on the bucket.
Summary: 6 FAIL, 0 WARN, 7 PASS
Score: 38/100 (grade F)
```

## Saída real

O bloco acima é ilustrativo. Aqui está uma varredura de verdade — número da conta e access key trocados por placeholders seguros, o resto (score, nota, achados) exatamente como foi retornado por esta versão:

<img src="examples/terminal.svg" width="760" alt="aegis --fail-on high, saída real de terminal">

`aegis --format html` transforma o mesmo resultado num cartão compartilhável:

<img src="examples/score-card.png" width="620" alt="Card HTML do Aegis com score, nota e gráfico de donut dos achados por severidade">

Clicar em **Export PDF** nessa página gera um [PDF pronto pra A4](examples/report.pdf) num clique só — sem configuração extra. Baixe o [`score-card.html`](examples/score-card.html) e abra você mesmo pra testar ao vivo.

## Instalação

Requer Python 3.11 ou superior.

```bash
pip install aegisaws
```

Ou a partir do código-fonte:

```bash
git clone https://github.com/davigarciia/aegisaws.git
cd aegisaws
pip install .
```

Com Docker:

```bash
docker build -t aegis .
docker run --rm -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY -e AWS_SESSION_TOKEN aegis --regions us-east-1
```

## Uso

```bash
aegis                                        # perfil e região padrão
aegis --profile producao --regions us-east-1 sa-east-1
aegis --regions all                          # todas as regiões habilitadas na conta
aegis --format json > report.json
aegis --fail-on high                         # falha o pipeline em achados HIGH ou CRITICAL
aegis --format html > score.html             # cartão de score compartilhável
```

| Opção | Descrição |
| :--- | :--- |
| `--profile` | Perfil da AWS. Sem ele, vale a cadeia padrão de credenciais (variáveis de ambiente, SSO, IAM Role). |
| `--regions` | Regiões separadas por espaço ou vírgula, ou `all`. Padrão: a região configurada no perfil. |
| `--format` | `table` (padrão), `json`, `md` ou `html`. |
| `--fail-on` | `critical`, `high`, `medium`, `low` ou `none` (padrão). |
| `--show-passed` | Mostra também as checagens aprovadas em `table` e `md`. O JSON sempre traz todas. |
| `--show-account-id` | Mostra o ID completo da conta em `--format html`. Padrão: redigido (ex: `••••-••••-9012`), seguro pra compartilhar. |

### Credenciais AWS

O Aegis não inventa um jeito próprio de autenticar — ele usa exatamente as mesmas credenciais que o AWS CLI usa. Se você nunca configurou isso nesta máquina:

- **Access key:** rode `aws configure` e cole seu Access Key ID e Secret Access Key (encontre em *IAM → Users → Security credentials* no Console AWS).
- **SSO / Identity Center:** rode `aws configure sso` e siga as instruções.
- **Já trabalha com várias contas?** Cada uma é um *profile* nomeado em `~/.aws/credentials` / `~/.aws/config`. Escolha um com `aegis --profile <nome>`, do mesmo jeito que rodaria `aws --profile <nome> ...`.

Ainda não tem nada configurado em `~/.aws`? Comece por aqui: [Configurando o AWS CLI](https://docs.aws.amazon.com/cli/latest/userguide/cli-chap-configure.html).

Seja qual for a identidade usada, ela só precisa de acesso de **leitura** — veja [Permissões mínimas](#permissões-mínimas) logo abaixo pra lista exata.

### Score de segurança

Toda execução calcula um score de 0 a 100 e uma nota de A a F. O score pesa *checagens*, não *recursos*: uma checagem conta uma vez, tenha ela encontrado um bucket não conforme ou cinquenta, então o score reflete quantos controles distintos estão faltando, não o tamanho da conta. Checagens que só puderam retornar `WARN` (ex: permissão faltando) ficam de fora do score, mas são reportadas separadamente.

`--format html` gera o score como um único arquivo HTML autocontido — um cartão escuro e compartilhável, mais a tabela completa de achados — feito pra ser printado e postado, do mesmo jeito que se compartilha um score de crédito. O ID da conta vem redigido por padrão, então o arquivo é seguro pra compartilhar sem expor a conta.

Abra o arquivo num navegador e clique em **Export PDF** (ou aperte Cmd/Ctrl+P) pra salvar um PDF pronto pra impressão, formatado em A4, com um layout claro e de alto contraste feito pra papel — o botão de exportar nunca aparece no PDF gerado.

Se o Windows bloquear o `aegis.exe` (Smart App Control), use `python -m aegisaws` com as mesmas opções.

### Resultados e códigos de saída

- `PASS`: o controle está atendido.
- `FAIL`: o controle não está atendido.
- `WARN`: não foi possível verificar, por exemplo por falta de permissão. A auditoria ficou parcial.

| Código | Significado |
| :--- | :--- |
| `0` | Auditoria concluída, sem falhas no nível de `--fail-on` ou acima |
| `1` | Há falhas no nível de `--fail-on` ou acima |
| `2` | A auditoria não pôde ser executada (credenciais, região ou argumentos inválidos) |

Um `WARN` não altera o código de saída. Em CI, confira o aviso exibido em *stderr*.

## Checagens

| ID | Verifica | Severidade |
| :--- | :--- | :--- |
| `IAM-001` | Conta root sem MFA | CRITICAL |
| `IAM-002` | Access key ativa criada há mais de 90 dias | HIGH |
| `IAM-003` | Access key ativa sem uso há mais de 90 dias | MEDIUM |
| `IAM-004` | Política gerenciada pelo cliente com `*` em Action e Resource | HIGH |
| `S3-001` | Bucket sem Block Public Access completo, somando as configurações da conta e do bucket | CRITICAL |
| `S3-002` | Bucket sem criptografia padrão | MEDIUM |
| `NET-001` | Security Group com SSH (22) ou RDP (3389) aberto à internet, em IPv4 ou IPv6 | CRITICAL |
| `NET-002` | Security Group com porta de banco (1433, 3306, 5432, 27017) aberta à internet, em IPv4 ou IPv6 | CRITICAL |
| `LOG-001` | Região sem trilha ativa do CloudTrail com validação de integridade | HIGH |
| `BAK-001` | Snapshot público de EBS ou RDS, ou região com volumes EBS ou instâncias RDS sem plano no AWS Backup | HIGH |

Limites conhecidos:

- `IAM-004` não analisa políticas inline.
- `BAK-001` confirma que existe um plano de backup, não que ele cobre todos os recursos.
- `S3-002` raramente falha, porque a AWS criptografa todos os buckets por padrão desde janeiro de 2023.

## Permissões mínimas

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AegisReadOnly",
      "Effect": "Allow",
      "Action": [
        "backup:ListBackupPlans",
        "cloudtrail:DescribeTrails",
        "cloudtrail:GetTrailStatus",
        "ec2:DescribeRegions",
        "ec2:DescribeSecurityGroups",
        "ec2:DescribeSnapshots",
        "ec2:DescribeVolumes",
        "iam:GetAccessKeyLastUsed",
        "iam:GetAccountSummary",
        "iam:GetPolicyVersion",
        "iam:ListAccessKeys",
        "iam:ListPolicies",
        "iam:ListUsers",
        "rds:DescribeDBClusterSnapshotAttributes",
        "rds:DescribeDBClusterSnapshots",
        "rds:DescribeDBInstances",
        "rds:DescribeDBSnapshotAttributes",
        "rds:DescribeDBSnapshots",
        "s3:GetAccountPublicAccessBlock",
        "s3:GetBucketPublicAccessBlock",
        "s3:GetEncryptionConfiguration",
        "s3:ListAllMyBuckets"
      ],
      "Resource": "*"
    }
  ]
}
```

## GitHub Actions

O exemplo usa OIDC, sem chaves fixas. Substitua o ARN da role e a URL do repositório.

```yaml
name: AWS audit

on:
  schedule:
    - cron: "0 9 * * 1"
  workflow_dispatch:

permissions:
  id-token: write
  contents: read

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/aegis-audit
          aws-region: us-east-1
      - uses: actions/setup-python@v5
        with:
          python-version: "3.13"
      - run: pip install aegisaws
      - run: aegis --regions all --fail-on high
```

Em repositórios públicos, os logs do workflow também são públicos e expõem os achados. Rode a auditoria em um repositório privado.

## Desenvolvimento

```bash
python -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
ruff check . && ruff format --check . && pytest
```

Os testes simulam a AWS com `moto` e não acessam nenhuma conta real.

## Licença

[Apache 2.0](LICENSE)
