#include <iostream>
#include <fstream>
#include <vector>
#include <string>
#include <filesystem>
#include <algorithm>
#include <iomanip>

// Namespace alias for cleaner code
namespace fs = std::filesystem;

// Constants for Arika format
const size_t SECTOR_SIZE = 0x800;
const size_t TABLE_LIMIT = 0xA000;

// Structure for Generic file entries
// Variables initialized to 0 to prevent C26495 warnings
struct GenericEntry {
    std::string name;
    uint32_t offset = 0;
    uint32_t size = 0;
};

// ==========================================
// HELPER FUNCTIONS
// ==========================================

std::string sanitize_path(const char* raw_name, size_t max_len) {
    std::string name;
    for (size_t i = 0; i < max_len; ++i) {
        if (raw_name[i] == '\0') break;
        name += raw_name[i];
    }

    // Normalize path separators
    std::replace(name.begin(), name.end(), '/', static_cast<char>(fs::path::preferred_separator));
    std::replace(name.begin(), name.end(), '\\', static_cast<char>(fs::path::preferred_separator));

    // Remove invalid filename characters
    std::string invalid_chars = "<>:\"|?*";
    for (char& c : name) {
        if (invalid_chars.find(c) != std::string::npos) c = '_';
    }

    // Trim whitespace
    name.erase(0, name.find_first_not_of(" \t\n\r"));
    name.erase(name.find_last_not_of(" \t\n\r") + 1);

    return name;
}

uint32_t read_u32(const std::vector<uint8_t>& buffer, size_t offset) {
    if (offset + 4 > buffer.size()) return 0;
    return buffer[offset] | (buffer[offset + 1] << 8) | (buffer[offset + 2] << 16) | (buffer[offset + 3] << 24);
}

// ==========================================
// LOGIC 1: GENERIC FORMAT (PAC, MDT, ETC)
// ==========================================

void process_generic(const fs::path& file_path) {
    std::cout << "[GENERIC MODE] Processing: " << file_path.filename() << std::endl;

    std::ifstream f_in(file_path, std::ios::binary);
    if (!f_in) {
        std::cerr << "[ERROR] Could not open file." << std::endl;
        return;
    }

    // Get file size
    f_in.seekg(0, std::ios::end);
    size_t file_size = f_in.tellg();
    f_in.seekg(0, std::ios::beg);

    // Logic: Offset at 0xC (12) points to the start of data
    if (file_size < 16) {
        std::cerr << "[ERROR] File is too small." << std::endl;
        return;
    }

    std::vector<uint8_t> header_check(16);
    f_in.read(reinterpret_cast<char*>(header_check.data()), 16);

    uint32_t first_offset = read_u32(header_check, 12);

    // Basic validation
    if (first_offset == 0 || first_offset > file_size || (first_offset % 16 != 0)) {
        std::cerr << "[ERROR] Invalid format or suspicious start offset (" << first_offset << ")." << std::endl;
        return;
    }

    uint32_t num_files = first_offset / 16;
    std::cout << "[INFO] Entries detected: " << num_files << std::endl;

    // Read file table
    f_in.seekg(0, std::ios::beg);
    std::vector<uint8_t> table_data(first_offset);
    f_in.read(reinterpret_cast<char*>(table_data.data()), first_offset);

    std::vector<GenericEntry> entries;
    entries.reserve(num_files);

    for (uint32_t i = 0; i < num_files; ++i) {
        size_t ptr = i * 16;
        GenericEntry entry;

        entry.name = sanitize_path(reinterpret_cast<const char*>(&table_data[ptr]), 12);
        entry.offset = read_u32(table_data, ptr + 12);

        entries.push_back(entry);
    }

    // Prepare output directory
    fs::path output_dir = file_path.parent_path() / ("EXTRACTED_" + file_path.stem().string());
    if (!fs::exists(output_dir)) fs::create_directory(output_dir);

    int extracted_count = 0;

    for (size_t i = 0; i < entries.size(); ++i) {
        uint32_t current_offset = entries[i].offset;
        uint32_t next_offset = (i < entries.size() - 1) ? entries[i + 1].offset : static_cast<uint32_t>(file_size);

        if (next_offset < current_offset) {
            std::cerr << "[WARNING] Invalid offset for " << entries[i].name << ". Skipping." << std::endl;
            continue;
        }

        uint32_t size = next_offset - current_offset;
        if (size == 0) continue;

        // Extract
        std::vector<char> buffer(size);
        f_in.seekg(current_offset, std::ios::beg);
        f_in.read(buffer.data(), size);

        std::string final_name = entries[i].name;
        if (final_name.empty()) final_name = "FILE_" + std::to_string(i);

        fs::path out_path = output_dir / final_name;

        if (out_path.has_parent_path()) fs::create_directories(out_path.parent_path());

        std::ofstream f_out(out_path, std::ios::binary);
        f_out.write(buffer.data(), size);

        extracted_count++;
        if (extracted_count % 50 == 0) std::cout << "\rExtracting: " << extracted_count << "/" << num_files << std::flush;
    }

    std::cout << "\n[SUCCESS] " << extracted_count << " files extracted to: " << output_dir.string() << std::endl;
}

// ==========================================
// LOGIC 2: ARIKA.DAT + PS2.DAT
// ==========================================

void process_arika(const fs::path& arika_path, const fs::path& ps2_path) {
    std::cout << "[ARIKA MODE] Reading table: " << arika_path.filename() << std::endl;

    std::ifstream f_arika(arika_path, std::ios::binary);
    if (!f_arika) { std::cerr << "[ERROR] Failed to open ARIKA.DAT" << std::endl; return; }

    f_arika.seekg(0, std::ios::end);
    size_t file_size = f_arika.tellg();
    f_arika.seekg(0, std::ios::beg);

    std::vector<uint8_t> buffer(file_size);
    f_arika.read(reinterpret_cast<char*>(buffer.data()), file_size);
    f_arika.close();

    // Decrypt (XOR)
    std::cout << "[INFO] Decrypting table..." << std::endl;
    std::vector<uint8_t> key(buffer.begin(), buffer.begin() + 16);
    size_t limit = (TABLE_LIMIT < file_size) ? TABLE_LIMIT : file_size;

    for (size_t i = 16; i < limit; ++i) {
        uint8_t k = key[i % 16];
        uint8_t b = buffer[i];
        b = ((b >> 4) | (b << 4)) & 0xFF;
        b = ~b;
        buffer[i] = (b - k);
    }

    uint32_t base_off = read_u32(buffer, 20);
    std::cout << "[INFO] Base Offset: " << base_off << std::endl;

    std::ifstream f_data(ps2_path, std::ios::binary);
    if (!f_data) { std::cerr << "[ERROR] PS2.DAT not found in the same folder!" << std::endl; return; }

    fs::path output_dir = arika_path.parent_path() / "EXTRACTED_ARIKA";
    if (!fs::exists(output_dir)) fs::create_directory(output_dir);

    size_t ptr = 32;
    int count = 0;

    std::cout << "[INFO] Starting extraction..." << std::endl;

    while (ptr + 32 <= buffer.size()) {
        uint32_t offset_raw = read_u32(buffer, ptr + 20);
        uint32_t size = read_u32(buffer, ptr + 28);

        if (size >= 0x80000000) break;
        if (size == 0) { ptr += 32; continue; }

        std::string name = sanitize_path(reinterpret_cast<const char*>(&buffer[ptr]), 20);
        int64_t real_offset = (static_cast<int64_t>(offset_raw) - base_off) * SECTOR_SIZE;

        if (real_offset >= 0) {
            std::vector<char> data(size);
            f_data.seekg(real_offset, std::ios::beg);
            f_data.read(data.data(), size);

            fs::path p = output_dir / name;
            if (p.has_parent_path()) fs::create_directories(p.parent_path());

            std::ofstream out(p, std::ios::binary);
            out.write(data.data(), size);
            count++;
        }
        ptr += 32;
        if (count % 50 == 0) std::cout << "\rExtracted: " << count << std::flush;
    }
    std::cout << "\n[SUCCESS] Total Arika files: " << count << std::endl;
}

// ==========================================
// MAIN (CLI & ENTRY POINT)
// ==========================================

int main(int argc, char* argv[]) {
    std::cout << "==========================================" << std::endl;
    std::cout << "   SFEX3 Decryptor and Multi-Unpacker Tool made by Rabatini" << std::endl;
    std::cout << "==========================================" << std::endl;

    if (argc < 2) {
        // CLI Help Message
        std::cout << "\nUsage:" << std::endl;
        std::cout << "  Drag and drop a file onto this executable." << std::endl;
        std::cout << "  OR use command line:" << std::endl;
        std::cout << "  > SFEX3_Unpacker.exe <filename>" << std::endl;
        std::cout << "\nSupported Files:" << std::endl;
        std::cout << "  1. ARIKA.DAT (Requires PS2.DAT in same folder)" << std::endl;
        std::cout << "  2. Generic Archives (.PAC, .MDT, etc.)" << std::endl;

        std::cout << "\nPress ENTER to exit...";
        std::cin.get();
        return 0;
    }

    // Process Argument
    fs::path input_path = argv[1];

    if (!fs::exists(input_path)) {
        std::cerr << "[ERROR] File not found: " << input_path << std::endl;
        return 1;
    }

    std::string filename = input_path.filename().string();
    std::string upper_name = filename;
    std::transform(upper_name.begin(), upper_name.end(), upper_name.begin(), ::toupper);

    // Detect Mode
    if (upper_name == "ARIKA.DAT") {
        fs::path ps2_path = input_path.parent_path() / "PS2.DAT";
        process_arika(input_path, ps2_path);
    }
    else if (upper_name == "PS2.DAT") {
        fs::path arika_path = input_path.parent_path() / "ARIKA.DAT";
        process_arika(arika_path, input_path);
    }
    else {
        // Assume Generic Format
        process_generic(input_path);
    }

    std::cout << "\nPress ENTER to exit...";
    std::cin.get();
    return 0;
}