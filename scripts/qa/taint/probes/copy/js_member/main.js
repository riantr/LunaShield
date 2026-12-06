function f(user) {
  const o = { x: 1 };
  o.x = user;
  eval(o.x);
}
