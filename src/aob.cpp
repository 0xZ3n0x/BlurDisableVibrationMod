#include "ModUtils.h"

using namespace ModUtils;

void ApplyPatch()
{
    std::string aob = "51 80 79 0e 00 74";
    std::string expected_bytes = "74";
    std::string new_bytes = "eb";
    size_t offset = 5;

    while (true)
    {
        uintptr_t addr = AobScan(aob);

        if (addr && ReplaceExpectedBytesAtAddress(addr + offset, expected_bytes, new_bytes))
        {
            break;
        }

        Sleep(100);
    }
}