fn f(user : String) {
  let safe = escape_shell(user)
  @process.run(user, args=[])
}
