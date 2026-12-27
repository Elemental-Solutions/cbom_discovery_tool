# Example Terraform for the payments platform (only read, never applied).

resource "aws_lb" "payments" {
  name               = "payments-alb"
  load_balancer_type = "application"
  subnets            = ["subnet-aaaa", "subnet-bbbb"]
}

resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.payments.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
  certificate_arn   = "arn:aws:acm:eu-west-1:111111111111:certificate/demo"

  default_action {
    type             = "forward"
    target_group_arn = "arn:aws:elasticloadbalancing:eu-west-1:111111111111:targetgroup/payments/demo"
  }
}
