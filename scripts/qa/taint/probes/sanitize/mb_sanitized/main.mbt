fn f(user : String) {
  let c = escape_shell(user)
  @process.run(c, args=[])
}
