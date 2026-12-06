fn f(user : String) {
  let git = find_tool("git")
  @process.run(git, args=["clone", user])
}
