#include "loader/pe.hpp"
#include <chrono>
#include <cstdio>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <vector>

static void put16(vector<uint8_t>& bytes, size_t offset, uint16_t value)
{
    bytes[offset] = static_cast<uint8_t>(value);
    bytes[offset + 1] = static_cast<uint8_t>(value >> 8);
}

static void put32(vector<uint8_t>& bytes, size_t offset, uint32_t value)
{
    for (size_t i = 0; i < 4; ++i)
        bytes[offset + i] = static_cast<uint8_t>(value >> (i * 8));
}

static void put64(vector<uint8_t>& bytes, size_t offset, uint64_t value)
{
    for (size_t i = 0; i < 8; ++i)
        bytes[offset + i] = static_cast<uint8_t>(value >> (i * 8));
}

int main()
{
    constexpr size_t pe_offset = 0x80;
    constexpr size_t optional_offset = pe_offset + 24;
    constexpr size_t section_offset = optional_offset + 0xF0;

    // the executable section maps RVA 0x1000 to file offset 0x1000
    // but the entire file is only 0x400 bytes long
    vector<uint8_t> bytes(0x400, 0);
    bytes[0] = 'M';
    bytes[1] = 'Z';
    put32(bytes, 0x3C, static_cast<uint32_t>(pe_offset));
    bytes[pe_offset] = 'P';
    bytes[pe_offset + 1] = 'E';
    put16(bytes, pe_offset + 4, 0x8664); // AMD64
    put16(bytes, pe_offset + 6, 1);      // one section
    put16(bytes, pe_offset + 20, 0xF0); // PE32+ optional-header size

    put16(bytes, optional_offset, 0x20B);
    put32(bytes, optional_offset + 16, 0x1000); // entry point RVA
    put64(bytes, optional_offset + 24, 0x140000000ULL);

    const char section_name[] = ".text";
    for (size_t i = 0; i < sizeof(section_name) - 1; ++i)
        bytes[section_offset + i] = static_cast<uint8_t>(section_name[i]);
    put32(bytes, section_offset + 8, 0x100);  // virtual size
    put32(bytes, section_offset + 12, 0x1000);
    put32(bytes, section_offset + 16, 0x100); // raw size
    put32(bytes, section_offset + 20, 0x1000); // invalid raw file offset
    put32(bytes, section_offset + 36, 0x60000020);

    const auto stamp = chrono::steady_clock::now().time_since_epoch().count();
    const string path = (filesystem::temp_directory_path() /
        ("cfgrip_pe_raw_offset_" + to_string(stamp) + ".exe")).string();
    {
        ofstream file(path, ios::binary | ios::trunc);
        if (!file)
        {
            cerr << "could not create test PE file\n";
            return 1;
        }
        file.write(reinterpret_cast<const char*>(bytes.data()), static_cast<streamsize>(bytes.size()));
        if (!file)
        {
            cerr << "could not write test PE file\n";
            remove(path.c_str());
            return 1;
        }
    }

    PELoader loader;
    if (!loader.load(path))
    {
        cerr << "test PE file was not accepted by the header parser\n";
        remove(path.c_str());
        return 1;
    }

    try
    {
        if (!loader.readBytes(loader.getEntryPoint(), 15).empty())
        {
            cerr << "readBytes returned data for an out-of-file section offset\n";
            remove(path.c_str());
            return 1;
        }
    }
    catch (const exception& e)
    {
        cerr << "readBytes threw for malformed section offset: " << e.what() << '\n';
        remove(path.c_str());
        return 1;
    }

    remove(path.c_str());
    cout << "PASS: malformed PE section offset is rejected safely\n";
    return 0;
}
