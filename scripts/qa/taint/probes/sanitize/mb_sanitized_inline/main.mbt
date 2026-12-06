fn f(user : String) {
  @process.run(escape_shell(user), args=[])
}
