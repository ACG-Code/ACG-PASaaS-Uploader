# ACG SaaS Uploader

A secure, feature-rich command-line tool for uploading and managing files in IBM Planning Analytics (TM1) via the TM1 REST API.

## Features:

- 🔐 **Secure credential encryption** using Fernet encryption
- 📁 **Nested folder creation** with automatic path handling
- 📤 **File upload/download** with compression support
- 📂 **Directory upload** — point at a folder to upload all files recursively, mirroring the subfolder structure in TM1
- 👁 **Directory watch** — monitor a folder and auto-upload files as they arrive, with debouncing and pattern filtering
- 🗜️ **Smart compression options**:
  - Transfer compression (faster uploads, stored uncompressed)
  - Storage compression (saves server space)
- 📋 **Support for all file types** (CSV, Excel, PDF, images, etc.)
- 🔄 **Automatic file overwrite** when files already exist
- 📊 **Detailed logging** with automatic rotation
- ⚡ **Batch operations** support

## Requirements

- Python 3.7+
- IBM Planning Analytics (TM1) SaaS instance
- API key with appropriate permissions

## Installation

### From Source

```bash
# Clone the repository
git clone <repository-url>
cd ACG_SaaS_Uploader

# Install dependencies
pip install -r requirements.txt
```

### Build Executable

```bash
# Build with version bump
python app_build.py --patch    # Bump patch version (1.0.0 → 1.0.1)
python app_build.py --minor    # Bump minor version (1.0.0 → 1.1.0)
python app_build.py --major    # Bump major version (1.0.0 → 2.0.0)

# Executable will be created in: dist/ACG_SaaS_Uploader.exe
```

## Quick Start

### 1. Generate Encryption Key

```bash
ACG_SaaS_Uploader generate-key
```

This creates `.fernet.key` - **keep this file secure and backed up!**

### 2. Create Configuration File

Create `config.ini` with one section per environment. The default section is `PA_SAAS`:

```ini
[PA_SAAS]
api_key = your-api-key-here
tenant = your-tenant-id
host = https://your-instance.planning-analytics.ibmcloud.com
database = tm1

[prod]
api_key = prod-api-key
tenant = prod-tenant-id
host = https://prod-instance.planning-analytics.ibmcloud.com
database = tm1

[dev]
api_key = dev-api-key
tenant = dev-tenant-id
host = https://dev-instance.planning-analytics.ibmcloud.com
database = tm1
```

Each section can be encrypted independently. Use `--profile=<name>` on any command to select a section.

### 3. Encrypt Configuration

```bash
ACG_SaaS_Uploader encrypt-config
```

Your credentials are now encrypted in `config.ini`. The key file is required to decrypt them.

### 4. Upload Your First File

```bash
# Upload a single file
ACG_SaaS_Uploader upload data.csv MyFolder

# Upload an entire directory (mirrors subfolder structure)
ACG_SaaS_Uploader upload ./data MyFolder
```

## Usage

### Upload Files

```bash
# Simple upload
ACG_SaaS_Uploader upload report.csv "Reports"

# Upload to nested folder (auto-creates folders)
ACG_SaaS_Uploader upload report.csv "Reports/2024/Q1"

# Upload an entire directory (mirrors subfolder structure under Reports)
ACG_SaaS_Uploader upload ./reports "Reports"

# Upload a directory with transfer compression
ACG_SaaS_Uploader upload ./data "Data/Import" --compress-transfer

# Upload with storage compression (saves space, stored as .gz)
ACG_SaaS_Uploader upload archive.csv "Archives" --compress

# Upload to custom parent path
ACG_SaaS_Uploader upload data.csv "MyFolder" --parent="Custom/Path"
```

### Watch a Directory

Monitor a directory and automatically upload files as they arrive. Subdirectory structure is mirrored in TM1. Press Ctrl+C to stop.

```bash
# Watch for any new file
ACG_SaaS_Uploader watch ./inbox "Staging/Daily"

# Watch for CSV files only, compress on transfer
ACG_SaaS_Uploader watch ./inbox "Staging/Daily" --patterns=*.csv --compress-transfer

# React to created events only, watch subdirectories too
ACG_SaaS_Uploader watch ./drops "Imports" --on-events=created --recursive

# Increase debounce window for large slow-writing files (default: 0.5s)
ACG_SaaS_Uploader watch ./inbox "Staging" --debounce=2.0
```

### Download Files

```bash
# Simple download
ACG_SaaS_Uploader download report.csv "Reports" --output=./downloads

# Download from nested folder
ACG_SaaS_Uploader download report.csv "Reports/2024/Q1" --output=./downloads

# Download and decompress (if file is .gz)
ACG_SaaS_Uploader download data.csv.gz "Archives" --output=./downloads --decompress
```

### Create Folders

```bash
# Create single folder
ACG_SaaS_Uploader create-folder "Projects"

# Create nested folder structure (auto-creates all parent folders)
ACG_SaaS_Uploader create-folder "Team/Finance/Budget/2024"

# Create in custom parent path
ACG_SaaS_Uploader create-folder "NewFolder" --parent="Custom/Path"
```

### Manage Credentials

```bash
# Generate new encryption key
ACG_SaaS_Uploader generate-key
ACG_SaaS_Uploader generate-key --output=custom_key.key

# Encrypt the default [PA_SAAS] section
ACG_SaaS_Uploader encrypt-config

# Encrypt a named profile section
ACG_SaaS_Uploader encrypt-config --profile=prod
ACG_SaaS_Uploader encrypt-config --profile=dev --key-file=custom_key.key
```

### Using Named Profiles

Add multiple sections to `config.ini` and select one at runtime with `--profile`:

```bash
# Upload using prod credentials
ACG_SaaS_Uploader upload data.csv "Reports" --profile=prod

# Watch using dev credentials
ACG_SaaS_Uploader watch ./inbox "Staging" --profile=dev

# Omitting --profile uses [PA_SAAS] (default)
ACG_SaaS_Uploader upload data.csv "Reports"
```

## Compression Options

### Transfer Compression (`--compress-transfer`) - **RECOMMENDED**

Compresses files during upload for faster transfer, then stores uncompressed on TM1.

**Benefits:**
- ⚡ Faster uploads (60-90% reduction in transfer time)
- 💾 Files stored ready-to-use (no decompression needed)
- 🌐 Saves bandwidth

**Best for:**
- Large CSV files
- Text-based data files
- JSON/XML files
- Log files
- Office documents

**Example:**
```bash
ACG_SaaS_Uploader upload large_report.csv "Reports" --compress-transfer
# Result: Uploads 10 MB instead of 50 MB, stored as report.csv (50 MB)
```

### Storage Compression (`--compress`)

Compresses and stores files as `.gz` on TM1 to save server storage space.

**Benefits:**
- 💾 Saves server storage (60-90% reduction)
- 📦 Good for archival purposes

**Considerations:**
- Files must be downloaded and decompressed to use
- Adds `.gz` extension to filename

**Example:**
```bash
ACG_SaaS_Uploader upload archive.csv "Archives" --compress
# Result: Stored as archive.csv.gz on TM1
```

### Compression Performance by File Type

| File Type | Typical Reduction | Recommended Option |
|-----------|------------------|-------------------|
| CSV, TXT, JSON, XML | 70-90% | `--compress-transfer` |
| Excel (.xlsx, .xls) | 30-60% | `--compress-transfer` |
| Office Docs (.docx) | 30-60% | `--compress-transfer` |
| Log Files | 70-85% | `--compress-transfer` |
| PDF | 10-40% | Optional |
| Images (.jpg, .png) | 0-10% | Not recommended |
| Already compressed (.zip, .gz) | 0-5% | Not recommended |

## Supported File Types

The uploader supports **all file types**, including:

- **Spreadsheets**: `.csv`, `.xlsx`, `.xls`, `.xlsm`
- **Documents**: `.pdf`, `.docx`, `.doc`, `.txt`, `.md`, `.rtf`
- **Images**: `.jpg`, `.png`, `.gif`, `.bmp`, `.svg`, `.tiff`
- **Data**: `.json`, `.xml`, `.parquet`, `.feather`, `.avro`
- **Compressed**: `.zip`, `.tar`, `.gz`, `.7z`, `.rar`
- **Code**: `.py`, `.js`, `.sql`, `.r`, `.sas`, `.java`, `.cpp`
- **Any other binary or text file**

## Command Reference

### upload

Upload a file or directory to TM1. When `<file_path>` is a directory, all files are uploaded recursively and the local subfolder structure is mirrored under `<folder_name>`.

```bash
ACG_SaaS_Uploader upload <file_path> <folder_name> [OPTIONS]
```

**Options:**
- `--parent=<path>` - Parent path in TM1 (default: Files)
- `--compress` - Store compressed on TM1 (adds .gz extension)
- `--compress-transfer` - Compress during transfer only (stored uncompressed)
- `--key-file=<file>` - Path to encryption key (default: .fernet.key)
- `--config=<file>` - Path to config file (default: config.ini)

### watch

Monitor a directory and automatically upload files to TM1 as they arrive. Runs until Ctrl+C. Subdirectory structure is mirrored in TM1.

```bash
ACG_SaaS_Uploader watch <watch_path> <folder_name> [OPTIONS]
```

**Options:**
- `--parent=<path>` - Parent path in TM1 (default: Files)
- `--patterns=<globs>` - Comma-separated glob patterns to match (default: `*`)
- `--on-events=<events>` - Comma-separated events to react to: `created`, `modified` (default: `created,modified`)
- `--recursive` - Watch subdirectories recursively
- `--debounce=<secs>` - Seconds to wait after the last event before uploading (default: `0.5`)
- `--compress` - Store files compressed on TM1
- `--compress-transfer` - Compress during transfer only
- `--key-file=<file>` - Path to encryption key (default: .fernet.key)
- `--config=<file>` - Path to config file (default: config.ini)

### download

Download a file from TM1.

```bash
ACG_SaaS_Uploader download <file_name> <folder_name> [OPTIONS]
```

**Options:**
- `--parent=<path>` - Parent path in TM1 (default: Files)
- `--output=<path>` - Output directory (default: current directory)
- `--decompress` - Automatically decompress if file is .gz
- `--key-file=<file>` - Path to encryption key (default: .fernet.key)
- `--config=<file>` - Path to config file (default: config.ini)

### create-folder

Create a folder or nested folder structure in TM1.

```bash
ACG_SaaS_Uploader create-folder <folder_name> [OPTIONS]
```

**Options:**
- `--parent=<path>` - Parent path in TM1 (default: Files)
- `--key-file=<file>` - Path to encryption key (default: .fernet.key)
- `--config=<file>` - Path to config file (default: config.ini)

### generate-key

Generate a new Fernet encryption key.

```bash
ACG_SaaS_Uploader generate-key [--output=<file>]
```

**Options:**
- `--output=<file>` - Output file path (default: .fernet.key)

### encrypt-config

Encrypt API credentials in config.ini.

```bash
ACG_SaaS_Uploader encrypt-config [OPTIONS]
```

**Options:**
- `--key-file=<file>` - Path to encryption key (default: .fernet.key)
- `--config=<file>` - Path to config file (default: config.ini)

## Configuration

### config.ini Format

**Before encryption:**
```ini
[PA_SAAS]
api_key = your-api-key-here
tenant = your-tenant-id
host = https://your-instance.planning-analytics.ibmcloud.com
database = tm1
```

**After encryption:**
```ini
[PA_SAAS]
api_key = gAAAAABh... (encrypted)
tenant = gAAAAABh... (encrypted)
host = https://your-instance.planning-analytics.ibmcloud.com
database = tm1
encrypted = true
```

### Security Best Practices

1. **Generate a unique encryption key** for each environment
2. **Never commit** `.fernet.key` or unencrypted `config.ini` to version control
3. **Back up** your encryption key securely
4. **Use restrictive file permissions** on key and config files
5. **Rotate API keys** regularly
6. **Use different keys** for development and production

## Logging

Logs are automatically created and rotated:

- **Log file**: `ACG_SaaS_Uploader.log`
- **Rotation**: Daily at midnight
- **Retention**: Last 7 days
- **Format**: `YYYY-MM-DD HH:MM:SS - LEVEL - Message`

**Log levels:**
- `INFO` - Normal operations
- `ERROR` - Failed operations
- `WARNING` - Non-critical issues

## Examples

### Upload Workflow for Data Integration

```bash
# Upload a whole staging directory in one command (subfolders are mirrored)
ACG_SaaS_Uploader upload ./staging "DataIntegration/Staging" --compress-transfer

# Upload a single supplementary file alongside it
ACG_SaaS_Uploader upload data_dictionary.pdf "DataIntegration/Documentation"
```

### Directory Upload

Given a local structure like:

```
reports/
  daily/
    sales.csv
    inventory.xlsx
  weekly/
    summary.csv
```

Running:

```bash
ACG_SaaS_Uploader upload ./reports "Reports" --compress-transfer
```

Creates the equivalent structure in TM1:

```
Files/
  Reports/
    daily/
      sales.csv
      inventory.xlsx
    weekly/
      summary.csv
```

### Archive Old Files

```bash
# Upload with storage compression for archival
ACG_SaaS_Uploader upload old_data_2023.csv "Archives/2023" --compress
ACG_SaaS_Uploader upload old_data_2022.csv "Archives/2022" --compress
```

## Troubleshooting

### Authentication Failed

**Error:** `Authentication failed`

**Solutions:**
1. Verify API key is correct in `config.ini`
2. Check tenant ID is correct
3. Ensure API key has required permissions
4. Verify host URL is correct
5. Re-encrypt config: `ACG_SaaS_Uploader encrypt-config`

### File Not Found

**Error:** `File not found: <filename>`

**Solutions:**
1. Verify file path is correct
2. Check file exists in the specified folder
3. Ensure folder path uses forward slashes: `Folder/SubFolder`
4. Check parent path if using `--parent` option

### Key File Missing

**Error:** `Key file not found: .fernet.key`

**Solutions:**
1. Generate key: `ACG_SaaS_Uploader generate-key`
2. If key exists elsewhere, use `--key-file=<path>`
3. Restore key from backup

### Failed to Decrypt Configuration

**Error:** `Failed to decrypt configuration`

**Solutions:**
1. Ensure you're using the correct key file
2. Config may have been encrypted with different key
3. Re-encrypt with current key:
   - Decrypt config manually or restore unencrypted version
   - Run `ACG_SaaS_Uploader encrypt-config`

### Folder Already Exists

**Message:** `Folder 'X' already exists`

This is a **warning**, not an error. The operation continues successfully.

### Large File Upload Slow

**Solutions:**
1. Use `--compress-transfer` for faster uploads
2. Check network connection
3. Consider splitting very large files
4. Upload during off-peak hours

## Building from Source

### Prerequisites

```bash
pip install pyinstaller
```

### Build Commands

```bash
# Patch version (1.0.0 → 1.0.1)
python app_build.py --patch

# Minor version (1.0.0 → 1.1.0)
python app_build.py --minor

# Major version (1.0.0 → 2.0.0)
python app_build.py --major
```

### Build Output

- **Executable**: `dist/ACG_SaaS_Uploader.exe`
- **Build files**: `build/` (temporary, can be deleted)
- **Spec file**: `ACGUploader.spec` (auto-generated)

## Dependencies

```
requests>=2.31.0
cryptography>=41.0.0
docopt>=0.6.2
```

## License

© 2025 Application Consulting Group, Inc.

## Support

For support or questions, contact Application Consulting Group, Inc.

## Changelog

### Version 1.3.0
- Named profiles — multiple `[section]` entries in `config.ini`, selected at runtime with `--profile=<name>`

### Version 1.2.0
- Directory watch — monitor a folder and auto-upload files as they arrive, with debouncing, glob pattern filtering, and recursive subdirectory support

### Version 1.1.0
- Directory upload — point at a local folder to upload all files recursively, mirroring subfolder structure in TM1

### Version 1.0.0
- Initial release
- File upload/download functionality
- Nested folder creation
- Credential encryption
- Basic compression support
- Transfer compression mode
- Support for all file types
- Automatic logging with rotation
- Cross-platform support (Windows, Linux, Mac)