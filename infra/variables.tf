variable "build_id" {
  description = "Hash of frontend/dist, set by scripts/deploy.sh. Reported by /api/hello."
  type        = string
  default     = "dev"
}

variable "domain_name" {
  description = "The app's hostname. It must never change: installs, passkeys and the APK are tied to it."
  type        = string
  default     = "chat.example.org"
}

variable "hosted_zone" {
  description = "Existing Route 53 public zone (same account) that domain_name lives in."
  type        = string
  default     = "example.org"
}
