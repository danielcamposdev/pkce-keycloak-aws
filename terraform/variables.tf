variable "regiao" {
  description = "Região da AWS."
  type        = string
  default     = "us-east-1"
}

variable "perfil_aws" {
  description = "Perfil da AWS CLI. Sem valor, usa as credenciais padrão do ambiente."
  type        = string
  default     = null
}

variable "nome" {
  description = "Nome usado nos recursos e na tag projeto."
  type        = string
  default     = "pkce-estudo"
}

variable "tipo_instancia" {
  description = "Tipo da EC2 (x86_64). O Keycloak precisa de pelo menos 2 GB de memória."
  type        = string
  default     = "t3a.small"
}

variable "porta" {
  description = "Porta usada no seu PC e na máquina."
  type        = number
  default     = 9099

  validation {
    condition     = var.porta >= 1024 && var.porta <= 65535
    error_message = "Use uma porta entre 1024 e 65535."
  }
}

variable "horas_ate_excluir" {
  description = "Horas até a máquina se excluir sozinha, junto com o disco. Use 0 para desativar."
  type        = number
  default     = 8

  validation {
    condition     = var.horas_ate_excluir >= 0 && floor(var.horas_ate_excluir) == var.horas_ate_excluir
    error_message = "Use um número inteiro de horas, ou 0 para desativar."
  }
}
