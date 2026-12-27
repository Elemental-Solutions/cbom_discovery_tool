# Example Terraform for the customer portal (only read, never applied).
# The listener has no ssl_policy. AWS then uses ELBSecurityPolicy-2016-08:
# no hybrid post-quantum key exchange, and TLS 1.0 and 1.1 still allowed.

resource "aws_lb" "portal" {
  name               = "portal-alb"
  load_balancer_type = "application"
  subnets            = ["subnet-cccc", "subnet-dddd"]
}

resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.portal.arn
  port              = 443
  protocol          = "HTTPS"
  certificate_arn   = "arn:aws:acm:eu-west-1:111111111111:certificate/demo"

  default_action {
    type             = "forward"
    target_group_arn = "arn:aws:elasticloadbalancing:eu-west-1:111111111111:targetgroup/portal/demo"
  }
}

# Fix: add to the listener above
#   ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
