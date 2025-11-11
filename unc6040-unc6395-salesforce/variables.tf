variable "chronicle_location" {
  description = "Chronicle instance location"
  type        = string
  default     = "us"
}

variable "chronicle_instance" {
  description = "Chronicle instance ID (customer ID)"
  type        = string
}

variable "project_id" {
  description = "GCP Project ID"
  type        = string
}