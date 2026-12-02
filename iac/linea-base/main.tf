# Línea base de seguridad para la preparación SOC 2 (OpenTofu / Terraform).
# Cuenta + dos regiones (var.region_principal y la del proveedor aws.secundaria).
# Cada bloque indica el control de evidencias/controles.py que corrige.

terraform {
  required_providers {
    aws = {
      source                = "hashicorp/aws"
      version               = "~> 5.90"
      configuration_aliases = [aws.secundaria]
    }
  }
}

data "aws_caller_identity" "yo" {}
data "aws_region" "principal" {}
data "aws_region" "secundaria" { provider = aws.secundaria }

locals {
  cuenta   = data.aws_caller_identity.yo.account_id
  registro = "${var.nombre}-registros-auditoria-${local.cuenta}"
  etiquetas = {
    proyecto   = var.nombre
    gestionado = "opentofu"
    proposito  = "preparacion-soc2"
  }
}

# ---------- iam_politica_contrasenas (CC6.1) ----------
resource "aws_iam_account_password_policy" "fuerte" {
  minimum_password_length        = 14
  require_lowercase_characters   = true
  require_uppercase_characters   = true
  require_numbers                = true
  require_symbols                = true
  allow_users_to_change_password = true
  password_reuse_prevention      = 24
  max_password_age               = 90
}

# ---------- iam_consola_mfa / iam_politicas_por_grupo (CC6.1, CC6.3) ----------
# Permisos por grupo y MFA obligatoria: sin MFA, el usuario solo puede configurar su propio dispositivo.
resource "aws_iam_group" "desarrolladores" {
  name = "${var.nombre}-desarrolladores"
}

resource "aws_iam_policy" "exigir_mfa" {
  name = "${var.nombre}-exigir-mfa"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "DenegarTodoSinMFA"
      Effect    = "Deny"
      NotAction = ["iam:CreateVirtualMFADevice", "iam:EnableMFADevice", "iam:ListMFADevices", "iam:GetUser", "iam:ChangePassword", "sts:GetSessionToken"]
      Resource  = "*"
      Condition = { BoolIfExists = { "aws:MultiFactorAuthPresent" = "false" } }
    }]
  })
}

resource "aws_iam_group_policy_attachment" "mfa" {
  group      = aws_iam_group.desarrolladores.name
  policy_arn = aws_iam_policy.exigir_mfa.arn
}

resource "aws_iam_group_policy_attachment" "lectura" {
  group      = aws_iam_group.desarrolladores.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

resource "aws_iam_group_membership" "desarrolladores" {
  name  = "${var.nombre}-desarrolladores"
  group = aws_iam_group.desarrolladores.name
  users = var.usuarios_desarrolladores
}

# ---------- iam_claves_rotadas_90d / iam_sin_politicas_admin_total (CC6.1, CC6.3) ----------
# El despliegue deja de usar claves largas: GitHub Actions asume un rol por OIDC con permisos acotados.
resource "aws_iam_openid_connect_provider" "github" {
  url             = "https://token.actions.githubusercontent.com"
  client_id_list  = ["sts.amazonaws.com"]
  thumbprint_list = ["6938fd4d98bab03faadb97b34396831e3780aea1"]
}

resource "aws_iam_role" "despliegue" {
  name = "${var.nombre}-despliegue-oidc"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = aws_iam_openid_connect_provider.github.arn }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = { "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com" }
        StringLike   = { "token.actions.githubusercontent.com:sub" = "repo:${var.repo_github}:ref:refs/heads/main" }
      }
    }]
  })
}

resource "aws_iam_role_policy" "despliegue" {
  name = "desplegar-sitio"
  role = aws_iam_role.despliegue.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:PutObject", "s3:DeleteObject", "s3:ListBucket"]
      Resource = ["arn:aws:s3:::${var.bucket_datos}", "arn:aws:s3:::${var.bucket_datos}/*"]
    }]
  })
}

# ---------- s3_cuenta_bloqueo_publico (CC6.1, CC6.6) ----------
# En la simulación la API de S3 Control usa el host <cuenta>.127.0.0.1, que no resuelve: se aplica igual con boto3 (ver
# complementos en scripts/ejecutar_laboratorio.py).
resource "aws_s3_account_public_access_block" "cuenta" {
  count                   = var.es_simulacion ? 0 : 1
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

# ---------- Bucket de datos existente: s3_bucket_no_publico, s3_cifrado_por_defecto, s3_solo_tls, s3_versionado ----------
resource "aws_s3_bucket_public_access_block" "datos" {
  bucket                  = var.bucket_datos
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_acl" "datos" {
  bucket = var.bucket_datos
  acl    = "private"
}

resource "aws_s3_bucket_server_side_encryption_configuration" "datos" {
  bucket = var.bucket_datos
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.datos.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_versioning" "datos" {
  bucket = var.bucket_datos
  versioning_configuration { status = "Enabled" }
}

# Sustituye la política pública por una que solo deniega el tráfico sin TLS.
resource "aws_s3_bucket_policy" "datos" {
  bucket = var.bucket_datos
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "SoloTLS"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = ["arn:aws:s3:::${var.bucket_datos}", "arn:aws:s3:::${var.bucket_datos}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
  depends_on = [aws_s3_bucket_public_access_block.datos]
}

# ---------- kms_rotacion (CC6.1) ----------
resource "aws_kms_key" "datos" {
  description         = "${var.nombre}-datos"
  enable_key_rotation = true
  tags                = local.etiquetas
}

# Clave de la aplicación que ya existía sin rotación: se adopta (bloque import en la raíz) y se activa la rotación.
resource "aws_kms_key" "app" {
  description         = "${var.nombre}-app"
  enable_key_rotation = true
  lifecycle { ignore_changes = [description, tags, policy, key_usage, customer_master_key_spec] }
}

# ---------- Bucket de registros (CloudTrail y Config) ----------
resource "aws_s3_bucket" "registros" {
  bucket        = local.registro
  force_destroy = var.es_simulacion
  tags          = local.etiquetas
}

resource "aws_s3_bucket_public_access_block" "registros" {
  bucket                  = aws_s3_bucket.registros.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "registros" {
  bucket = aws_s3_bucket.registros.id
  rule {
    apply_server_side_encryption_by_default { sse_algorithm = "AES256" }
  }
}

resource "aws_s3_bucket_versioning" "registros" {
  bucket = aws_s3_bucket.registros.id
  versioning_configuration { status = "Enabled" }
}

resource "aws_s3_bucket_policy" "registros" {
  bucket = aws_s3_bucket.registros.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Sid = "SoloTLS", Effect = "Deny", Principal = "*", Action = "s3:*",
        Resource  = [aws_s3_bucket.registros.arn, "${aws_s3_bucket.registros.arn}/*"],
      Condition = { Bool = { "aws:SecureTransport" = "false" } } },
      { Sid = "CloudTrailAcl", Effect = "Allow", Principal = { Service = ["cloudtrail.amazonaws.com", "config.amazonaws.com"] },
      Action = "s3:GetBucketAcl", Resource = aws_s3_bucket.registros.arn },
      { Sid = "EscribirRegistros", Effect = "Allow", Principal = { Service = ["cloudtrail.amazonaws.com", "config.amazonaws.com"] },
        Action    = "s3:PutObject", Resource = "${aws_s3_bucket.registros.arn}/AWSLogs/${local.cuenta}/*",
      Condition = { StringEquals = { "s3:x-amz-acl" = "bucket-owner-full-control" } } },
    ]
  })
  depends_on = [aws_s3_bucket_public_access_block.registros]
}

# ---------- cloudtrail_multirregion / cloudtrail_validacion_archivos (CC7.2, CC8.1) ----------
# moto no enruta la cabecera X-Amz-Target que usa el SDK de Go para CloudTrail (devuelve 404): en la simulación el rastro
# se crea con boto3 con los mismos parámetros (complementos en scripts/ejecutar_laboratorio.py).
resource "aws_cloudtrail" "organizacion" {
  count                         = var.es_simulacion ? 0 : 1
  name                          = "${var.nombre}-rastro"
  s3_bucket_name                = aws_s3_bucket.registros.id
  is_multi_region_trail         = true
  include_global_service_events = true
  enable_log_file_validation    = true
  enable_logging                = true
  tags                          = local.etiquetas
  depends_on                    = [aws_s3_bucket_policy.registros]
}

# ---------- guardduty_activo (CC7.2) ----------
resource "aws_guardduty_detector" "principal" {
  enable = true
  tags   = local.etiquetas
}

resource "aws_guardduty_detector" "secundaria" {
  provider = aws.secundaria
  enable   = true
  tags     = local.etiquetas
}

# ---------- securityhub_activo (CC7.1) ----------
# moto no implementa UpdateSecurityHubConfiguration (que este recurso llama siempre): en la simulación Security Hub se activa
# con EnableSecurityHub desde scripts/ejecutar_laboratorio.py y queda anotado en verificacion/laboratorio.json.
resource "aws_securityhub_account" "principal" {
  count = var.es_simulacion ? 0 : 1
}

resource "aws_securityhub_account" "secundaria" {
  count    = var.es_simulacion ? 0 : 1
  provider = aws.secundaria
}

# ---------- config_grabando (CC7.1, CC8.1) ----------
resource "aws_iam_role" "config" {
  name = "${var.nombre}-config"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "config.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy_attachment" "config" {
  role       = aws_iam_role.config.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWS_ConfigRole"
}

resource "aws_config_configuration_recorder" "principal" {
  name     = "${var.nombre}-grabador"
  role_arn = aws_iam_role.config.arn
  recording_group {
    all_supported                 = true
    include_global_resource_types = true
  }
}

resource "aws_config_delivery_channel" "principal" {
  name           = "${var.nombre}-canal"
  s3_bucket_name = aws_s3_bucket.registros.id
  depends_on     = [aws_config_configuration_recorder.principal, aws_s3_bucket_policy.registros]
}

resource "aws_config_configuration_recorder_status" "principal" {
  name       = aws_config_configuration_recorder.principal.name
  is_enabled = true
  depends_on = [aws_config_delivery_channel.principal]
}

resource "aws_config_configuration_recorder" "secundaria" {
  provider = aws.secundaria
  name     = "${var.nombre}-grabador"
  role_arn = aws_iam_role.config.arn
  recording_group {
    all_supported                 = true
    include_global_resource_types = false
  }
}

resource "aws_config_delivery_channel" "secundaria" {
  provider       = aws.secundaria
  name           = "${var.nombre}-canal"
  s3_bucket_name = aws_s3_bucket.registros.id
  depends_on     = [aws_config_configuration_recorder.secundaria, aws_s3_bucket_policy.registros]
}

resource "aws_config_configuration_recorder_status" "secundaria" {
  provider   = aws.secundaria
  name       = aws_config_configuration_recorder.secundaria.name
  is_enabled = true
  depends_on = [aws_config_delivery_channel.secundaria]
}

# ---------- ec2_ebs_cifrado_por_defecto (CC6.1, C1.1) ----------
resource "aws_ebs_encryption_by_default" "principal" {
  enabled = true
}

resource "aws_ebs_encryption_by_default" "secundaria" {
  provider = aws.secundaria
  enabled  = true
}

# ---------- ec2_sg_por_defecto_cerrado (CC6.6): adopta el grupo por defecto y le quita todas las reglas ----------
data "aws_vpc" "principal" { default = true }

data "aws_vpc" "secundaria" {
  provider = aws.secundaria
  default  = true
}

resource "aws_default_security_group" "principal" {
  vpc_id = data.aws_vpc.principal.id
}

resource "aws_default_security_group" "secundaria" {
  provider = aws.secundaria
  vpc_id   = data.aws_vpc.secundaria.id
}

# ---------- ec2_sg_sin_puertos_admin_abiertos (CC6.6): el grupo admin solo acepta la VPN ----------
# Se importa el grupo existente (bloque import en la raíz) y se reemplazan sus reglas.
resource "aws_security_group" "admin" {
  name        = "${var.nombre}-admin"
  description = "Acceso admin (demo)"
  vpc_id      = data.aws_vpc.principal.id
  ingress {
    description = "SSH solo desde la VPN"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.cidr_vpn]
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
  lifecycle { ignore_changes = [description, name] }
}

# ---------- rds_cifrado / rds_no_publico / rds_copias_7_dias (CC6.1, CC6.6, A1.2, C1.1) ----------
# Una instancia RDS no se puede cifrar en el sitio: se toma una instantánea, se copia cifrada y se restaura.
# Retirar la instancia vieja es un paso de operación con aprobación (scripts/operaciones.py), no de la IaC.
resource "aws_db_snapshot" "origen" {
  db_instance_identifier = var.rds_origen
  db_snapshot_identifier = "${var.rds_origen}-antes-de-cifrar"
}

resource "aws_db_snapshot_copy" "cifrada" {
  source_db_snapshot_identifier = aws_db_snapshot.origen.db_snapshot_arn
  target_db_snapshot_identifier = "${var.rds_origen}-cifrada"
  kms_key_id                    = aws_kms_key.datos.arn
}

# En la simulación el proveedor se queda esperando tras RestoreDBInstanceFromDBSnapshot contra moto: la restauración desde
# la copia cifrada que crea esta IaC se hace con boto3 con los mismos parámetros (complementos).
resource "aws_db_instance" "cifrada" {
  count                   = var.es_simulacion ? 0 : 1
  identifier              = "${var.rds_origen}-cifrada"
  instance_class          = "db.t3.micro"
  snapshot_identifier     = aws_db_snapshot_copy.cifrada.id
  storage_encrypted       = true
  kms_key_id              = aws_kms_key.datos.arn
  publicly_accessible     = false
  backup_retention_period = 7
  deletion_protection     = !var.es_simulacion
  skip_final_snapshot     = var.es_simulacion
  tags                    = merge(local.etiquetas, { respaldo = "si" })
}

# ---------- backup_plan (A1.2) ----------
resource "aws_backup_vault" "principal" {
  name        = "${var.nombre}-boveda"
  kms_key_arn = aws_kms_key.datos.arn
}

resource "aws_backup_plan" "diario" {
  name = "${var.nombre}-diario"
  rule {
    rule_name         = "diario-35-dias"
    target_vault_name = aws_backup_vault.principal.name
    schedule          = "cron(0 7 * * ? *)"
    lifecycle { delete_after = 35 }
  }
}

resource "aws_iam_role" "backup" {
  name = "${var.nombre}-backup"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "backup.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy_attachment" "backup" {
  role       = aws_iam_role.backup.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSBackupServiceRolePolicyForBackup"
}

# moto no implementa CreateBackupSelection: en la simulación se omite (el control backup_plan solo mira el plan).
resource "aws_backup_selection" "etiquetados" {
  count        = var.es_simulacion ? 0 : 1
  name         = "etiqueta-respaldo-si"
  plan_id      = aws_backup_plan.diario.id
  iam_role_arn = aws_iam_role.backup.arn
  selection_tag {
    type  = "STRINGEQUALS"
    key   = "respaldo"
    value = "si"
  }
}
