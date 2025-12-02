# Auditoría de AWS Identity Center

Módulo para auditar usuarios, grupos, permission sets y actividad en AWS Identity Center.

## Características

- Auditoría completa de toda la organización o cuentas específicas
- Análisis de actividad mediante CloudTrail/Athena
- Detección de usuarios inactivos
- Identificación de permisos excesivos (AdministratorAccess, PowerUserAccess)
- Soporte para perfiles SSO y CloudShell
- Reporte JSON detallado

## Requisitos

```bash
pip install boto3
```

## Estructura

```
audit_identity_center/
├── __init__.py       # Metadata del paquete
├── utils.py          # Validación de perfiles y parseo de archivos
├── aws_clients.py    # Funciones de AWS (Identity Center, Organizations, Athena)
├── report.py         # Generación y formateo de reportes
└── main.py           # CLI y orquestación
```

## Uso

### Auditoría completa de la organización

```bash
python audit_identity_center.py \
  --profile-security PROFILE_SECURITY \
  --profile-trail PROFILE_TRAIL \
  --athena-output s3://aws-athena-query-results-ACCOUNT_ID-REGION/ \
  --region us-east-2
```

### Cuentas específicas desde archivo

```bash
# Formato del archivo accounts.txt:
# 111111111111:Cuenta Produccion
# 222222222222:Cuenta Desarrollo
# 333333333333

python audit_identity_center.py \
  --accounts-file accounts.txt \
  --profile-security PROFILE_SECURITY \
  --profile-trail PROFILE_TRAIL \
  --athena-output s3://aws-athena-query-results-ACCOUNT_ID-REGION/
```

### Cuentas específicas desde CLI

```bash
python audit_identity_center.py \
  --accounts 111111111111,222222222222 \
  --profile-security PROFILE_SECURITY \
  --profile-trail PROFILE_TRAIL \
  --athena-output s3://aws-athena-query-results-ACCOUNT_ID-REGION/
```

### Combinación de archivo y CLI

```bash
python audit_identity_center.py \
  --accounts-file accounts.txt \
  --accounts 444444444444 \
  --profile-security PROFILE_SECURITY \
  --profile-trail PROFILE_TRAIL \
  --athena-output s3://aws-athena-query-results-ACCOUNT_ID-REGION/
```

### En CloudShell

```bash
python audit_identity_center.py --no-profile
```

### Sin análisis de CloudTrail

```bash
python audit_identity_center.py \
  --profile-security PROFILE_SECURITY \
  --skip-cloudtrail
```

## Parámetros

| Parámetro | Descripción | Default |
|-----------|-------------|---------|
| `--region` | Región de AWS | `us-east-2` |
| `--days` | Días de actividad a analizar | `60` |
| `--accounts-file` | Archivo con IDs de cuentas | - |
| `--accounts` | IDs de cuentas separados por comas | - |
| `--profile-security` | Perfil de la cuenta administradora | - |
| `--profile-trail` | Perfil con el trail organizacional | - |
| `--no-profile` | Ejecutar sin perfiles (CloudShell) | `false` |
| `--skip-cloudtrail` | Omitir análisis de CloudTrail | `false` |
| `--athena-database` | Base de datos Athena | `cloudtrail_db` |
| `--athena-workgroup` | Workgroup de Athena | `primary` |
| `--athena-output` | Ubicación de salida de Athena (obligatorio si no se usa --skip-cloudtrail) | - |
| `--output` | Archivo de salida | `identity_center_audit.json` |

## Permisos Requeridos

### Cuenta de Seguridad (Identity Center)

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "sso:ListInstances",
        "sso:DescribePermissionSet",
        "sso:ListPermissionSets",
        "sso:ListManagedPoliciesInPermissionSet",
        "sso:GetInlinePolicyForPermissionSet",
        "sso:ListCustomerManagedPolicyReferencesInPermissionSet",
        "sso:ListAccountAssignments",
        "identitystore:ListUsers",
        "identitystore:ListGroups",
        "identitystore:ListGroupMemberships",
        "organizations:ListAccounts",
        "organizations:DescribeAccount"
      ],
      "Resource": "*"
    }
  ]
}
```

### Cuenta de CloudTrail (opcional)

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "athena:StartQueryExecution",
        "athena:GetQueryExecution",
        "athena:GetQueryResults",
        "s3:GetObject",
        "s3:PutObject",
        "glue:GetTable",
        "glue:GetDatabase"
      ],
      "Resource": "*"
    }
  ]
}
```

## Reporte de Salida

El reporte JSON incluye:

### Metadata
- Fecha de generación
- Región
- Período de análisis
- Alcance (organización completa o cuentas específicas)

### Summary
- Total de usuarios, grupos, permission sets, cuentas
- Usuarios con/sin actividad
- Total de asignaciones

### Secciones Detalladas
- **users**: Lista de usuarios con asignaciones directas, membresías de grupos y actividad por cuenta
- **groups**: Lista de grupos con miembros y asignaciones
- **permission_sets**: Lista de permission sets con políticas y conteo de asignaciones
- **inactive_users**: Usuarios sin actividad en el período analizado
- **excessive_permissions**: Permission sets con políticas administrativas

## Ejemplo de Reporte

```json
{
  "metadata": {
    "generated_at": "2025-12-01T12:00:00",
    "region": "us-east-2",
    "analysis_period_days": 60,
    "scope": "specific_accounts",
    "target_accounts": ["111111111111", "222222222222"]
  },
  "summary": {
    "total_users": 25,
    "total_groups": 8,
    "total_permission_sets": 12,
    "total_accounts": 2,
    "total_assignments": 45,
    "users_with_activity": 20,
    "users_without_activity": 5
  },
  "inactive_users": [
    {
      "user_name": "john.doe",
      "email": "john.doe@example.com",
      "direct_assignments": 2,
      "group_memberships": 1
    }
  ],
  "excessive_permissions": [
    {
      "permission_set": "AdminAccess",
      "reason": "Contiene politicas administrativas",
      "policies": ["AdministratorAccess"],
      "assignments_count": 3
    }
  ]
}
```

## Comandos AWS CLI Equivalentes

### Validar perfil SSO

```bash
aws sso login --profile PROFILE_NAME
aws sts get-caller-identity --profile PROFILE_NAME
```

### Listar instancias de Identity Center

```bash
aws sso-admin list-instances --profile PROFILE_NAME
```

### Listar usuarios

```bash
aws identitystore list-users \
  --identity-store-id d-1234567890 \
  --profile PROFILE_NAME
```

## Troubleshooting

### Error: Token expirado

```bash
aws sso login --profile PROFILE_NAME
```

### Error: No se encontró instancia de Identity Center

Verificar que la región sea correcta y que Identity Center esté habilitado.

### Error: Query Athena falló

Verificar que:
- La base de datos Athena existe
- El workgroup está configurado
- El bucket S3 de salida es accesible
- La tabla `cloudtrail_logs` existe

### Timeout en Athena

Aumentar `max_wait` en `aws_clients.py` o reducir el período de análisis con `--days`.

## Notas

- El script valida automáticamente los perfiles SSO antes de ejecutar
- Si no se especifican cuentas, audita toda la organización
- La actividad de CloudTrail se correlaciona por `principalId` que contiene `AWSReservedSSO`
- Los usuarios inactivos son aquellos con asignaciones pero sin actividad en el período
