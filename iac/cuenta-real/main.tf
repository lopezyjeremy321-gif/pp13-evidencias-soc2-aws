# Raíz para una cuenta REAL del cliente. No se ha aplicado nunca en este proyecto (no hay cuenta AWS).
# Flujo: el cliente crea un rol de despliegue propio (distinto del rol de auditor de solo lectura), el cambio entra por pull
# request con el `tofu plan` adjunto, y solo se aplica con la aprobación escrita del cliente y de la firma.
#   tofu init && tofu plan -out plan.bin    # revisar y adjuntar al PR
#   tofu apply plan.bin                     # solo tras la aprobación

terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.90"
    }
  }
  # Recomendado: estado remoto cifrado en la cuenta del cliente.
  # backend "s3" { bucket = "...-tofu-estado" key = "linea-base.tfstate" region = "us-east-1" encrypt = true use_lockfile = true }
}

variable "rol_despliegue" {
  description = "ARN del rol de despliegue que el cliente crea para los cambios aprobados"
  type        = string
}

variable "region_secundaria" {
  type    = string
  default = "us-west-2"
}

variable "sg_admin_id" { type = string }
variable "kms_app_id" { type = string }

provider "aws" {
  region = "us-east-1"
  assume_role { role_arn = var.rol_despliegue }
  default_tags { tags = { gestionado = "opentofu", proposito = "preparacion-soc2" } }
}

provider "aws" {
  alias  = "secundaria"
  region = var.region_secundaria
  assume_role { role_arn = var.rol_despliegue }
  default_tags { tags = { gestionado = "opentofu", proposito = "preparacion-soc2" } }
}

module "linea_base" {
  source                   = "../linea-base"
  providers                = { aws = aws, aws.secundaria = aws.secundaria }
  nombre                   = "CAMBIAR-nombre-cliente"
  bucket_datos             = "CAMBIAR-bucket-de-datos"
  rds_origen               = "CAMBIAR-instancia-rds"
  usuarios_desarrolladores = []
  cidr_vpn                 = "CAMBIAR/32"
  repo_github              = "CAMBIAR-owner/CAMBIAR-repo"
}

import {
  to = module.linea_base.aws_security_group.admin
  id = var.sg_admin_id
}

import {
  to = module.linea_base.aws_kms_key.app
  id = var.kms_app_id
}
