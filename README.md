# Simple Windows Virus (For Windows x64)

Note: Only for education purposes

A harmless virus, it only infects other exes in current directory, not doing anything extra.

## Install

Requires a C compiler and FASM. E.g:

```cmd
gcc bootstrapper.c -o bootstrapper
fasm payload.fasm payload.bin
./bootstrapper.exe another_exe.exe
```

After this `another_exe.exe` is infected, it can and will infect other exes in the current directory if it is ran.
