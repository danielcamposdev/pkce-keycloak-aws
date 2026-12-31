# --- Dados da conta ---

# Nem toda zona oferece todos os tipos de instância.
data "aws_ec2_instance_type_offerings" "zonas" {
  location_type = "availability-zone"

  filter {
    name   = "instance-type"
    values = [var.tipo_instancia]
  }
}

data "aws_ssm_parameter" "al2023" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

# --- Rede própria, isolada do resto da conta ---

resource "aws_vpc" "this" {
  cidr_block = "10.90.0.0/24"
  tags       = { Name = var.nome }
}

resource "aws_internet_gateway" "this" {
  vpc_id = aws_vpc.this.id
  tags   = { Name = var.nome }
}

resource "aws_subnet" "this" {
  vpc_id            = aws_vpc.this.id
  cidr_block        = "10.90.0.0/26"
  availability_zone = sort(data.aws_ec2_instance_type_offerings.zonas.locations)[0]
  tags              = { Name = var.nome }

  lifecycle {
    ignore_changes = [availability_zone]
  }
}

resource "aws_route_table" "this" {
  vpc_id = aws_vpc.this.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.this.id
  }

  tags = { Name = var.nome }
}

resource "aws_route_table_association" "this" {
  subnet_id      = aws_subnet.this.id
  route_table_id = aws_route_table.this.id
}

# --- Acesso: SSH somente a partir do EC2 Instance Connect Endpoint ---

resource "aws_security_group" "endpoint" {
  name        = "${var.nome}-endpoint"
  description = "EC2 Instance Connect Endpoint"
  vpc_id      = aws_vpc.this.id
  tags        = { Name = "${var.nome}-endpoint" }
}

resource "aws_security_group" "maquina" {
  name        = "${var.nome}-maquina"
  description = "Maquina com Keycloak e a aplicacao"
  vpc_id      = aws_vpc.this.id
  tags        = { Name = "${var.nome}-maquina" }
}

resource "aws_vpc_security_group_egress_rule" "endpoint_ssh" {
  security_group_id            = aws_security_group.endpoint.id
  referenced_security_group_id = aws_security_group.maquina.id
  ip_protocol                  = "tcp"
  from_port                    = 22
  to_port                      = 22
}

resource "aws_vpc_security_group_ingress_rule" "maquina_ssh" {
  security_group_id            = aws_security_group.maquina.id
  referenced_security_group_id = aws_security_group.endpoint.id
  ip_protocol                  = "tcp"
  from_port                    = 22
  to_port                      = 22
}

# Saida liberada para instalar o Docker e baixar as imagens.
resource "aws_vpc_security_group_egress_rule" "maquina_internet" {
  security_group_id = aws_security_group.maquina.id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "-1"
}

resource "aws_ec2_instance_connect_endpoint" "this" {
  subnet_id          = aws_subnet.this.id
  security_group_ids = [aws_security_group.endpoint.id]
  preserve_client_ip = false
  tags               = { Name = var.nome }
}

# --- Máquina ---

locals {
  raiz = "${path.module}/.."

  arquivos = [
    "docker-compose.yml",
    "api/Dockerfile",
    "api/go.mod",
    "api/main.go",
    "api/token.go",
    "app/index.html",
    "app/app.js",
    "keycloak/estudo-pkce-realm.json",
    "nginx/default.conf",
  ]

  # Os mesmos arquivos usados no Docker Compose local vão para /opt/pkce.
  cloud_config = {
    write_files = concat(
      [for arquivo in local.arquivos : {
        path        = "/opt/pkce/${arquivo}"
        permissions = "0644"
        content     = file("${local.raiz}/${arquivo}")
      }],
      [{
        path        = "/opt/pkce/setup.sh"
        permissions = "0755"
        content = templatefile("${path.module}/setup.sh.tftpl", {
          porta = var.porta
          horas = var.horas_ate_excluir
        })
      }],
    )
    runcmd = [["/opt/pkce/setup.sh"]]
  }
}

resource "aws_instance" "this" {
  ami                         = data.aws_ssm_parameter.al2023.insecure_value
  instance_type               = var.tipo_instancia
  subnet_id                   = aws_subnet.this.id
  vpc_security_group_ids      = [aws_security_group.maquina.id]
  associate_public_ip_address = true # usado apenas para a saída à internet

  # Compactado porque o user data é limitado a 16 KB.
  user_data_base64            = base64gzip("#cloud-config\n${yamlencode(local.cloud_config)}")
  user_data_replace_on_change = true

  # O desligamento agendado no setup.sh exclui a máquina e o disco.
  instance_initiated_shutdown_behavior = "terminate"

  metadata_options {
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    volume_size           = 30
    volume_type           = "gp3"
    encrypted             = true
    delete_on_termination = true
  }

  tags        = { Name = var.nome }
  volume_tags = { Name = var.nome, projeto = var.nome }

  lifecycle {
    ignore_changes = [ami] # uma imagem nova não deve recriar a máquina
  }

  depends_on = [
    aws_route_table_association.this,
    aws_vpc_security_group_egress_rule.maquina_internet,
  ]
}
