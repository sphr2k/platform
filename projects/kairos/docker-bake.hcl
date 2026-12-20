target "image" {
  context   = "projects/kairos"
  platforms = ["linux/amd64", "linux/arm64"]
}

target "rpi4" {
  context = "projects/kairos"
  platforms = ["linux/arm64"]
  args = {
    KAIROS_MODEL = "rpi4"
  }
}

target "edge" {
  context = "projects/kairos/edge"
  platforms = ["linux/amd64"]
}
