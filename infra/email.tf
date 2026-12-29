# Mail for signup and recovery codes. SES domain identity with DKIM and DMARC. Production access is
# already enabled in this account. No event destinations and no configuration-set logging: nothing about a message
# is stored (I7). MAIL FROM stays the default (amazonses.com).

resource "aws_sesv2_email_identity" "app" {
  email_identity = var.domain_name
}

# Easy DKIM: three CNAMEs. count, not for_each: the tokens are only known after the identity exists.
resource "aws_route53_record" "dkim" {
  count = 3

  zone_id = data.aws_route53_zone.app.zone_id
  name    = "${aws_sesv2_email_identity.app.dkim_signing_attributes[0].tokens[count.index]}._domainkey.${var.domain_name}"
  type    = "CNAME"
  ttl     = 600
  records = ["${aws_sesv2_email_identity.app.dkim_signing_attributes[0].tokens[count.index]}.dkim.amazonses.com"]
}

# No report address (rua): reports would be mail data we do not want. Strict alignment, reject spoofs.
resource "aws_route53_record" "dmarc" {
  zone_id = data.aws_route53_zone.app.zone_id
  name    = "_dmarc.${var.domain_name}"
  type    = "TXT"
  ttl     = 600
  records = ["v=DMARC1; p=reject; adkim=s"]
}
