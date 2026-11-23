# Artcat — infraestructura de la PoC (fragmento representativo)
# Almacenamiento cifrado para documentos KYC (INE y biometría) y grupo de seguridad del servicio de cobros.
# Solo se valida y escanea en el pipeline (terraform validate + Checkov); no se despliega en una cuenta real.

terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = "mx-central-1" # Región Mexico (Central): residencia de datos en México
}

data "aws_caller_identity" "current" {}

variable "vpc_id" {
  description = "VPC privada de la cuenta Producción IFPE"
  type        = string
  default     = "vpc-00000000000000000"
}

variable "gateway_cidr" {
  description = "Rango privado desde el que API Gateway (VPC Link) llega al servicio"
  type        = string
  default     = "10.20.0.0/24"
}

# ---------- Llave KMS propia para los datos KYC ----------
resource "aws_kms_key" "kyc" {
  description             = "Artcat - llave para documentos KYC"
  enable_key_rotation     = true
  deletion_window_in_days = 30

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "AdministracionPorLaCuenta"
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root" }
      Action    = "kms:*"
      Resource  = "*"
    }]
  })
}

# ---------- Bitácoras de acceso (cuenta Bitácoras) ----------
resource "aws_s3_bucket" "logs" {
  # checkov:skip=CKV_AWS_18:Es el propio bucket de bitácoras; registrar sus accesos crearía un ciclo.
  # checkov:skip=CKV_AWS_144:La replicación entre regiones se resolverá con el sitio de contingencia (KIO), no con otra región de AWS.
  # checkov:skip=CKV2_AWS_62:Las notificaciones de eventos no aplican a un bucket de bitácoras.
  bucket = "artcat-ifpe-bitacoras-acceso"
}

resource "aws_s3_bucket_versioning" "logs" {
  bucket = aws_s3_bucket.logs.id
  versioning_configuration { status = "Enabled" }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "logs" {
  bucket = aws_s3_bucket.logs.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.kyc.arn
    }
  }
}

resource "aws_s3_bucket_public_access_block" "logs" {
  bucket                  = aws_s3_bucket.logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_lifecycle_configuration" "logs" {
  bucket = aws_s3_bucket.logs.id
  rule {
    id     = "retencion-bitacoras"
    status = "Enabled"
    filter {}
    expiration { days = 1825 } # 5 años de retención
    abort_incomplete_multipart_upload { days_after_initiation = 7 }
  }
}

# ---------- Documentos KYC: INE y biometría (dato sensible) ----------
resource "aws_s3_bucket" "kyc" {
  # checkov:skip=CKV_AWS_144:La replicación entre regiones se resolverá con el sitio de contingencia (KIO), no con otra región de AWS.
  # checkov:skip=CKV2_AWS_62:Las notificaciones de eventos se agregarán en la fase 2 junto con Amazon Macie.
  bucket = "artcat-ifpe-kyc-documentos"
}

resource "aws_s3_bucket_versioning" "kyc" {
  bucket = aws_s3_bucket.kyc.id
  versioning_configuration { status = "Enabled" }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "kyc" {
  bucket = aws_s3_bucket.kyc.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.kyc.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_public_access_block" "kyc" {
  bucket                  = aws_s3_bucket.kyc.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_logging" "kyc" {
  bucket        = aws_s3_bucket.kyc.id
  target_bucket = aws_s3_bucket.logs.id
  target_prefix = "kyc/"
}

resource "aws_s3_bucket_lifecycle_configuration" "kyc" {
  bucket = aws_s3_bucket.kyc.id
  rule {
    id     = "versiones-anteriores"
    status = "Enabled"
    filter {}
    noncurrent_version_expiration { noncurrent_days = 365 }
    abort_incomplete_multipart_upload { days_after_initiation = 7 }
  }
}

# ---------- Grupo de seguridad del servicio de cobros ----------
resource "aws_security_group" "cobros" {
  # checkov:skip=CKV2_AWS_5:El grupo se asocia a los nodos de EKS en otro módulo, fuera de esta PoC.
  name        = "artcat-cobros"
  description = "Servicio de cobros: solo trafico desde API Gateway (VPC Link)"
  vpc_id      = var.vpc_id

  ingress {
    description = "HTTPS desde API Gateway"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = [var.gateway_cidr]
  }

  egress {
    description = "Salida solo hacia la red privada (proxy de salida y bases de datos)"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}
