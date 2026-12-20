/* A table and a function an executable points at from its own data rather
 * than through a GOT slot, as a C++ executable's typeinfo points into
 * libstdc++'s __class_type_info vtable. */
const long table[4] = {10, 20, 30, 40};

long twice(long x)
{
    return 2 * x;
}
