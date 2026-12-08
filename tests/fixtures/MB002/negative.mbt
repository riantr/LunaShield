fn main {
  let d = @fs.write_file(path, data)
  let e = @fs.read_file("config/rules.json")
  let f = @fs.read_text("config/rules.json")
  let g = @fs.read_dir(some_dir)
}
