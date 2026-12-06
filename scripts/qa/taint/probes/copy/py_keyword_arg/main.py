def f(user):
    prog = build()
    eval(prog, globals=user)
