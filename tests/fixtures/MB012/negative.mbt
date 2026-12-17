fn main {
  @fs.read_file("config/rules.json")
  @fs.write_text("config/out.json", data)
  @fs.remove("config/tmp.txt")
}
