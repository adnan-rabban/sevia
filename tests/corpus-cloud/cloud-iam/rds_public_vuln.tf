resource "aws_db_instance" "orders" {
  identifier          = "orders-prod"
  storage_encrypted   = true
  publicly_accessible = true
}
