variable "nombre" {
  description = "Prefijo de los recursos (p. ej. agenda-ceiba)"
  type        = string
}

variable "bucket_datos" {
  description = "Bucket de datos existente que se endurece (no se recrea)"
  type        = string
}

variable "rds_origen" {
  description = "Identificador de la instancia RDS sin cifrar que se migra a una copia cifrada"
  type        = string
}

variable "usuarios_desarrolladores" {
  description = "Usuarios IAM humanos que pasan al grupo con MFA obligatoria"
  type        = list(string)
  default     = []
}

variable "cidr_vpn" {
  description = "Único rango autorizado para SSH (VPN corporativa)"
  type        = string
}

variable "repo_github" {
  description = "owner/repo autorizado a asumir el rol de despliegue por OIDC"
  type        = string
}

variable "es_simulacion" {
  description = "true solo contra moto: permite borrar sin instantánea final"
  type        = bool
  default     = false
}
