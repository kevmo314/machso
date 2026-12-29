/* The process has one environment, the host's. */
char *aot_linux_getenv(const char *name) { return getenv(name); }
char *aot_linux_secure_getenv(const char *name) { return getenv(name); }
static int aot_environment_result(int result) {
    if (result) *g___errno_location()=aot_linux_errno(errno);
    return result;
}
int aot_linux_setenv(const char *name,const char *value,int overwrite) {
    return aot_environment_result(setenv(name,value,overwrite));
}
int aot_linux_unsetenv(const char *name) { return aot_environment_result(unsetenv(name)); }
int aot_linux_putenv(char *string) { return aot_environment_result(putenv(string)); }
int aot_linux_clearenv(void) {
    char **environment=*_NSGetEnviron();
    if (environment) *environment=NULL;
    return 0;
}
