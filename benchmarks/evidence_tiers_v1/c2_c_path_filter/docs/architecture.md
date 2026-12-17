# Path Filter Architecture

`pathfilter` prepares archive or HTTP relative paths for filesystem lookup:

- `include/pathfilter.h`: Public constants, status codes, and normalization API.
- `src/extcheck.c`: Case-insensitive file extension allowlist checks.
- `src/pathfilter.c`: Separator normalization, leading-slash stripping, relative segment filtering, and root-relative path joining.
- `src/loader.c`: Bounded file reading helper using resolved target paths.
