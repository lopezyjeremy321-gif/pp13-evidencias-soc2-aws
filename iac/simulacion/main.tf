# Raíz para el LABORATORIO SIMULADO: el proveedor apunta al servidor moto local (scripts/ejecutar_laboratorio.py lo arranca
# en 127.0.0.1:4631). Nunca toca AWS real: credenciales ficticias y todos los endpoints en localhost.

terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.90"
    }
  }
}

variable "endpoint" {
  type    = string
  default = "http://127.0.0.1:4631"
}

variable "sg_admin_id" { type = string }
variable "kms_existente" { type = string }

locals {
  servicios = ["iam", "sts", "s3", "s3control", "ec2", "rds", "kms", "cloudtrail", "guardduty", "configservice", "securityhub", "backup"]
}

provider "aws" {
  region                      = "us-east-1"
  access_key                  = "simulacion"
  secret_key                  = "simulacion"
  skip_credentials_validation = true
  skip_metadata_api_check     = true
  skip_region_validation      = true
  s3_use_path_style           = true
  endpoints {
    iam           = var.endpoint
    sts           = var.endpoint
    s3            = var.endpoint
    s3control     = var.endpoint
    ec2           = var.endpoint
    rds           = var.endpoint
    kms           = var.endpoint
    cloudtrail    = var.endpoint
    guardduty     = var.endpoint
    configservice = var.endpoint
    securityhub   = var.endpoint
    backup        = var.endpoint
  }
}

provider "aws" {
  alias                       = "secundaria"
  region                      = "us-west-2"
  access_key                  = "simulacion"
  secret_key                  = "simulacion"
  skip_credentials_validation = true
  skip_metadata_api_check     = true
  skip_region_validation      = true
  s3_use_path_style           = true
  endpoints {
    iam           = var.endpoint
    sts           = var.endpoint
    s3            = var.endpoint
    s3control     = var.endpoint
    ec2           = var.endpoint
    rds           = var.endpoint
    kms           = var.endpoint
    cloudtrail    = var.endpoint
    guardduty     = var.endpoint
    configservice = var.endpoint
    securityhub   = var.endpoint
    backup        = var.endpoint
  }
}

module "linea_base" {
  source                   = "../linea-base"
  providers                = { aws = aws, aws.secundaria = aws.secundaria }
  nombre                   = "agenda-ceiba"
  bucket_datos             = "agenda-ceiba-adjuntos-demo"
  rds_origen               = "agenda-ceiba-db"
  usuarios_desarrolladores = ["ana.demo"]
  cidr_vpn                 = "10.20.0.0/16"
  repo_github              = "lopezyjeremy321-gif/pp13-evidencias-soc2-aws"
  es_simulacion            = true
}

# Recursos que ya existían en la cuenta: se adoptan en vez de recrearse.
import {
  to = module.linea_base.aws_security_group.admin
  id = var.sg_admin_id
}

import {
  to = module.linea_base.aws_kms_key.app
  id = var.kms_existente
}
