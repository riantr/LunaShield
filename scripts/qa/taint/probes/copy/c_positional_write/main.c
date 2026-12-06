void f(char *path) {
  char name[64];
  memcpy(name, path, strlen(path));
  fopen(name, "r");
}
