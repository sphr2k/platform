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
  context = "projects/kairos"
  dockerfile = "edge/Dockerfile"
  platforms = ["linux/amd64"]
}
