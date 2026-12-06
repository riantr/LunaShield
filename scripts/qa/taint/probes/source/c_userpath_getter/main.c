void f(void) {
  char *p = get_user_path();
  fopen(p, "r");
}
