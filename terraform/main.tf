# Artcat — infraestructura de la PoC (fragmento representativo)
# Almacenamiento para documentos KYC (INE y biometría) y grupo de seguridad del servicio de cobros.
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

variable "vpc_id" {
  description = "VPC privada de la cuenta Producción IFPE"
  type        = string
  default     = "vpc-00000000000000000"
}

# ---------- Documentos KYC: INE y biometría (dato sensible) ----------
resource "aws_s3_bucket" "kyc" {
  bucket = "artcat-ifpe-kyc-documentos"
}

# ---------- Grupo de seguridad del servicio de cobros ----------
resource "aws_security_group" "cobros" {
  name        = "artcat-cobros"
  description = "Servicio de cobros"
  vpc_id      = var.vpc_id

  ingress {
    description = "Administracion remota"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "HTTPS"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
