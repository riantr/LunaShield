function f(user) {
  const o = { x: 1 };
  o.x = "fixed";
  eval(o.x);
}
