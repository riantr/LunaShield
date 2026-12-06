def f(user):
    safe = escape(user)
    eval(user, user)
