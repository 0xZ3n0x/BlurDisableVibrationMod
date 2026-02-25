#pragma once

#include <fstream>
#include <iomanip>
#include <iterator>
#include <map>
#include <string>
#include <vector>
#include <sstream>

#include <fileapi.h>
#include <psapi.h>
#include <windows.h>

namespace ModUtils
{
    static std::ofstream muLogFile;
    static const std::string muAobMask = "?";

    static std::string GetCurrentProcessName()
    {
        char lpFilename[MAX_PATH];
        GetModuleFileNameA(nullptr, lpFilename, sizeof(lpFilename));
        std::string moduleName = strrchr(lpFilename, '\\');
        moduleName = moduleName.substr(1, moduleName.length());
        return moduleName;
    }

    template <typename... Types>
    static void Log(Types... args)
    {
        if (!muLogFile.is_open())
        {
            muLogFile.open(GetCurrentProcessName() + "_" + "Log.txt");
        }

        std::stringstream stream;
        stream << GetCurrentProcessName() << " > ";
        (stream << ... << args) << std::endl;

        if (muLogFile.is_open())
        {
            muLogFile << stream.str();
            muLogFile.flush();
        }
    }

    static DWORD_PTR GetProcessBaseAddress(DWORD processId)
    {
        DWORD_PTR baseAddress = 0;
        HANDLE processHandle = OpenProcess(PROCESS_ALL_ACCESS, FALSE, processId);
        HMODULE* moduleArray = nullptr;
        LPBYTE moduleArrayBytes = 0;
        DWORD bytesRequired = 0;

        if (processHandle)
        {
            if (EnumProcessModules(processHandle, nullptr, 0, &bytesRequired))
            {
                if (bytesRequired)
                {
                    moduleArrayBytes = (LPBYTE)LocalAlloc(LPTR, bytesRequired);
                    if (moduleArrayBytes)
                    {
                        unsigned int moduleCount;
                        moduleCount = bytesRequired / sizeof(HMODULE);
                        moduleArray = (HMODULE*)moduleArrayBytes;
                        if (EnumProcessModules(processHandle, moduleArray, bytesRequired, &bytesRequired))
                        {
                            baseAddress = (DWORD_PTR)moduleArray[0];
                        }
                        LocalFree(moduleArrayBytes);
                    }
                }
            }
            CloseHandle(processHandle);
        }
        return baseAddress;
    }

    static void ToggleMemoryProtection(bool protectionEnabled, uintptr_t address, size_t size)
    {
        static std::map<uintptr_t, DWORD> protectionHistory;
        if (protectionEnabled && protectionHistory.find(address) != protectionHistory.end())
        {
            VirtualProtect((void*)address, size, protectionHistory[address], &protectionHistory[address]);
            protectionHistory.erase(address);
        }
        else if (!protectionEnabled && protectionHistory.find(address) == protectionHistory.end())
        {
            DWORD oldProtection = 0;
            VirtualProtect((void*)address, size, PAGE_EXECUTE_READWRITE, &oldProtection);
            protectionHistory[address] = oldProtection;
        }
    }

    static void MemCopy(uintptr_t destination, uintptr_t source, size_t numBytes)
    {
        ToggleMemoryProtection(false, destination, numBytes);
        ToggleMemoryProtection(false, source, numBytes);
        memcpy((void*)destination, (void*)source, numBytes);
        ToggleMemoryProtection(true, source, numBytes);
        ToggleMemoryProtection(true, destination, numBytes);
    }

    static void MemSet(uintptr_t address, unsigned char byte, size_t numBytes)
    {
        ToggleMemoryProtection(false, address, numBytes);
        memset((void*)address, byte, numBytes);
        ToggleMemoryProtection(true, address, numBytes);
    }

    static uintptr_t RelativeToAbsoluteAddress(uintptr_t relativeAddressLocation)
    {
        uintptr_t absoluteAddress = 0;
        intptr_t relativeAddress = 0;
        MemCopy((uintptr_t)&relativeAddress, relativeAddressLocation, 4);
        absoluteAddress = relativeAddressLocation + 4 + relativeAddress;
        return absoluteAddress;
    }

    static std::vector<std::string> TokenifyAobString(std::string aob)
    {
        std::istringstream iss(aob);
        std::vector<std::string> aobTokens{ std::istream_iterator<std::string>{iss}, std::istream_iterator<std::string>{} };
        return aobTokens;
    }

    static bool IsAobValid(std::vector<std::string> aobTokens)
    {
        for (auto byte : aobTokens)
        {
            if (byte == muAobMask)
            {
                continue;
            }

            if (byte.length() != 2)
            {
                return false;
            }

            std::string whitelist = "0123456789abcdef";
            if (byte.find_first_not_of(whitelist) != std::string::npos)
            {
                return false;
            }
        }
        return true;
    }

    static bool VerifyAob(std::string aob)
    {
        auto aobTokens = TokenifyAobString(aob);
        if (!IsAobValid(aobTokens))
        {
            Log("AOB is invalid! (" + aob + ")");
            return false;
        };
        return true;
    }

    static bool VerifyAobs(std::vector<std::string> aobs)
    {
        for (auto aob : aobs)
        {
            if (!VerifyAob(aob))
            {
                return false;
            }
        }
        return true;
    }

    template <typename T>
    static std::string NumberToHexString(T number)
    {
        std::stringstream stream;
        stream << std::setfill('0') << std::setw(sizeof(T) * 2) << std::hex << number;
        return stream.str();
    }

    static std::string NumberToHexString(unsigned char number)
    {
        std::stringstream stream;
        stream << std::setw(2) << std::setfill('0') << std::hex << (unsigned int)number; // The << operator overload for unsigned chars screws us over unless this cast is done
        return stream.str();
    }

    static uintptr_t AobScan(std::string aob)
    {
        auto aobTokens = TokenifyAobString(aob);

        DWORD processId = GetCurrentProcessId();
        uintptr_t regionStart = GetProcessBaseAddress(processId);
        Log("Process name: ", GetCurrentProcessName());
        Log("Process ID: ", processId);
        Log("Process base address: ", NumberToHexString(regionStart));
        Log("AOB: ", aob);

        if (!VerifyAob(aob))
        {
            return 0;
        };

        size_t numRegionsChecked = 0;
        size_t maxRegionsToCheck = 10000;
        uintptr_t currentAddress = 0;
        while (numRegionsChecked < maxRegionsToCheck)
        {
            MEMORY_BASIC_INFORMATION memoryInfo = { 0 };
            if (VirtualQuery((void*)regionStart, &memoryInfo, sizeof(MEMORY_BASIC_INFORMATION)) == 0)
            {
                DWORD error = GetLastError();
                if (error == ERROR_INVALID_PARAMETER)
                {
                    Log("Reached end of scannable memory.");
                }
                else
                {
                    Log("VirtualQuery failed, error code: ", error);
                }
                break;
            }
            regionStart = (uintptr_t)memoryInfo.BaseAddress;
            uintptr_t regionSize = (uintptr_t)memoryInfo.RegionSize;
            uintptr_t regionEnd = regionStart + regionSize;
            uintptr_t protection = (uintptr_t)memoryInfo.Protect;
            uintptr_t state = (uintptr_t)memoryInfo.State;

            bool isMemoryReadable = (protection == PAGE_EXECUTE_READWRITE || protection == PAGE_EXECUTE_READ || protection == PAGE_READWRITE || protection == PAGE_READONLY ||
                protection == PAGE_WRITECOPY || protection == PAGE_EXECUTE_WRITECOPY) &&
                state == MEM_COMMIT;
            if (isMemoryReadable)
            {
                Log("Checking region: ", NumberToHexString(regionStart));
                currentAddress = regionStart;
                while (currentAddress < regionEnd - aobTokens.size())
                {
                    for (size_t i = 0; i < aobTokens.size(); i++)
                    {
                        if (aobTokens[i] == muAobMask)
                        {
                            currentAddress++;
                            continue;
                        }
                        else if (*(unsigned char*)currentAddress != (unsigned char)std::stoul(aobTokens[i], nullptr, 16))
                        {
                            currentAddress++;
                            break;
                        }
                        else if (i == aobTokens.size() - 1)
                        {
                            uintptr_t signature = currentAddress - aobTokens.size() + 1;
                            Log("Found signature at ", NumberToHexString(signature));
                            return signature;
                        }
                        currentAddress++;
                    }
                }
            }
            else
            {
                Log("Skipped region: ", NumberToHexString(regionStart));
            }

            numRegionsChecked++;
            regionStart += memoryInfo.RegionSize;
        }

        Log("Stopped at: ", NumberToHexString(currentAddress), ", num regions checked: ", numRegionsChecked);
        Log("Could not find signature!");
        return 0;
    }

    static std::vector<unsigned char> StringAobToRawAob(std::string aob)
    {
        std::vector<unsigned char> rawAob;
        auto tokenifiedAob = TokenifyAobString(aob);
        for (size_t i = 0; i < tokenifiedAob.size(); i++)
        {
            if (tokenifiedAob[i] == muAobMask)
            {
                Log("Cannot convert AOB with mask to raw AOB");
                return std::vector<unsigned char>();
            }

            unsigned char byte = (unsigned char)std::stoul(tokenifiedAob[i], nullptr, 16);
            rawAob.push_back(byte);
        }
        return rawAob;
    }

    static std::string RawAobToStringAob(std::vector<unsigned char> rawAob)
    {
        std::string aob;
        for (auto byte : rawAob)
        {
            auto string = NumberToHexString(byte);
            aob += string + " ";
        }
        aob.pop_back();
        return aob;
    }

    static bool CheckIfAobsMatch(std::string aob1, std::string aob2)
    {
        auto aob1Tokens = TokenifyAobString(aob1);
        auto aob2Tokens = TokenifyAobString(aob2);

        size_t shortestAobLength = aob1Tokens.size() < aob2Tokens.size() ? aob1Tokens.size() : aob2Tokens.size();
        for (size_t i = 0; i < shortestAobLength; i++)
        {
            bool tokenIsMasked = aob1Tokens[i] == muAobMask || aob2Tokens[i] == muAobMask;
            if (tokenIsMasked)
            {
                continue;
            }

            if (aob1Tokens[i] != aob2Tokens[i])
            {
                Log("Bytes do not match!");
                return false;
            }
        }
        return true;
    }

    static bool ReplaceExpectedBytesAtAddress(uintptr_t address, std::string expectedBytes, std::string newBytes)
    {
        if (!VerifyAobs({ expectedBytes, newBytes }))
        {
            return false;
        }

        auto expectedBytesTokens = TokenifyAobString(expectedBytes);
        std::vector<unsigned char> existingBytesBuffer(expectedBytesTokens.size(), 0);
        MemCopy((uintptr_t)&existingBytesBuffer[0], address, existingBytesBuffer.size());
        auto existingBytes = RawAobToStringAob(existingBytesBuffer);

        Log("Bytes at address: ", existingBytes);
        Log("Expected bytes: ", expectedBytes);
        Log("New bytes: ", newBytes);

        if (CheckIfAobsMatch(existingBytes, expectedBytes))
        {
            Log("Bytes match");
            auto rawNewBytes = StringAobToRawAob(newBytes);
            MemCopy(address, (uintptr_t)&rawNewBytes[0], rawNewBytes.size());
            Log("Patch applied");
            return true;
        }

        return false;
    }

} // namespace ModUtils
