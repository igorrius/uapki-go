// The server build links the UAPKI static libraries into a reactor module
// (no main); this file only gives the linker one object of its own.
int uapki_go_build_marker(void) { return 1; }
