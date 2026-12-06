def f(user):
    safe = escape(user)
    eval(safe)
