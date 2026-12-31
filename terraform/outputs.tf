locals {
  opcoes_cli = join(" ", compact([
    "--instance-id ${aws_instance.this.id}",
    "--connection-type eice",
    "--region ${var.regiao}",
    var.perfil_aws == null ? "" : "--profile ${var.perfil_aws}",
  ]))
}

output "tunel" {
  description = "Abre o túnel e um terminal na máquina. Deixe a janela aberta."
  value       = "aws ec2-instance-connect ssh ${local.opcoes_cli} --local-forwarding ${var.porta}:localhost:${var.porta}"
}

output "senhas" {
  description = "Rode dentro da máquina, no terminal aberto pelo túnel."
  value       = "sudo cat /opt/pkce/credenciais.txt"
}

output "aplicacao" {
  description = "Aplicação de estudo (com o túnel aberto)."
  value       = "http://localhost:${var.porta}"
}

output "painel_keycloak" {
  description = "Painel do Keycloak (com o túnel aberto)."
  value       = "http://localhost:${var.porta}/auth/admin/"
}
