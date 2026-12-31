terraform {
  required_version = ">= 1.5"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

provider "aws" {
  region  = var.regiao
  profile = var.perfil_aws

  default_tags {
    tags = {
      projeto = var.nome
    }
  }
}
