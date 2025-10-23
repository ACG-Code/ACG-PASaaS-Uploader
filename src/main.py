"""
Usage:
    ACG_SaaS_Uploader upload <file_path> <folder_name> [--parent=<path>] [--compress] [--compress-transfer] [--key-file=<file>] [--config=<file>]
    ACG_SaaS_Uploader download <file_name> <folder_name> [--parent=<path>] [--output=<path>] [--decompress] [--key-file=<file>] [--config=<file>]
    ACG_SaaS_Uploader create-folder <folder_name> [--parent=<path>] [--key-file=<file>] [--config=<file>]
    ACG_SaaS_Uploader generate-key [--output=<file>]
    ACG_SaaS_Uploader encrypt-config [--key-file=<file>] [--config=<file>]
    ACG_SaaS_Uploader -h | --help
    ACG_SaaS_Uploader --version

Arguments:
    <file_path>      Path to the file to upload
    <file_name>      Name of the file to download
    <folder_name>    Name of the folder in TM1 (supports nested paths with '/')

Options:
    -h --help              Show this screen
    --version              Show version
    --parent=<path>        Parent path in TM1 [default: Files]
    --compress             Store file compressed on TM1 (saves storage, file keeps .gz extension)
    --compress-transfer    Compress during transfer only (faster upload, stored uncompressed on TM1)
    --decompress           Automatically decompress downloaded file if it's compressed
    --output=<path>        Output path for downloaded file [default: .]
    --key-file=<file>      Path to Fernet key file [default: .fernet.key]
    --config=<file>        Path to config file [default: config.ini]

Commands:
    upload              Upload a file to TM1 (with optional compression)
    download            Download a file from TM1 (with optional decompression)
    create-folder       Create a folder in TM1 (supports nested paths)
    generate-key        Generate a new Fernet encryption key
    encrypt-config      Encrypt api_key and tenant in config.ini

Examples:
    # Generate encryption key (do this first)
    ACG_SaaS_Uploader generate-key

    # Encrypt your config.ini credentials
    ACG_SaaS_Uploader encrypt-config

    # Upload file without compression
    ACG_SaaS_Uploader upload data.csv MyFolder

    # Upload with compression - stored as compressed .gz file on TM1
    ACG_SaaS_Uploader upload large_report.csv "Reports/2024/Q1" --compress

    # Compress during transfer only - faster upload, stored uncompressed (RECOMMENDED)
    ACG_SaaS_Uploader upload large_report.csv "Reports/2024/Q1" --compress-transfer

    # Download compressed file and decompress locally
    ACG_SaaS_Uploader download report.csv.gz "Reports/2024/Q1" --output=./downloads --decompress

    # Create nested folder structure
    ACG_SaaS_Uploader create-folder "Team/Finance/Budget"
"""

import base64
import gzip
import io
import os
import sys
from configparser import ConfigParser
import re
import time
from urllib.parse import quote

import requests
from cryptography.fernet import Fernet, InvalidToken
from docopt import docopt
import logging
from logging.handlers import TimedRotatingFileHandler

APP_NAME = "ACG_SaaS_Uploader"


class FileCompression:
    """Handle file compression and decompression."""

    @staticmethod
    def compress(content: bytes, compression_level: int = 6) -> bytes:
        """
        Compress content using gzip.

        Args:
            content: Raw file content as bytes
            compression_level: Compression level (1-9, where 9 is maximum compression)

        Returns:
            Compressed content as bytes
        """
        return gzip.compress(content, compresslevel=compression_level)

    @staticmethod
    def decompress(content: bytes) -> bytes:
        """
        Decompress gzip content.

        Args:
            content: Compressed content as bytes

        Returns:
            Decompressed content as bytes
        """
        try:
            return gzip.decompress(content)
        except gzip.BadGzipFile:
            raise ValueError("File is not a valid gzip compressed file")

    @staticmethod
    def is_compressed(content: bytes) -> bool:
        """
        Check if content is gzip compressed by checking magic number.

        Args:
            content: Content to check

        Returns:
            True if content appears to be gzip compressed
        """
        return len(content) >= 2 and content[0:2] == b'\x1f\x8b'

    @staticmethod
    def compress_stream(content: bytes) -> io.BytesIO:
        """
        Create a compressed stream for efficient transfer.

        Args:
            content: Content to compress

        Returns:
            BytesIO stream with compressed content
        """
        compressed = FileCompression.compress(content)
        return io.BytesIO(compressed)


class ConfigEncryption:
    """Handle encryption/decryption of configuration values."""

    @staticmethod
    def generate_key(output_file: str = '.fernet.key') -> str:
        """Generate a new Fernet key and save it to a file."""
        key = Fernet.generate_key()
        with open(output_file, 'wb') as f:
            f.write(key)
        # Set restrictive permissions (Unix-like systems)
        try:
            os.chmod(output_file, 0o600)
        except Exception:
            pass  # Windows doesn't support chmod
        logging.info(f"✓ Encryption key generated and saved to: {output_file}")
        logging.info(f"⚠ IMPORTANT: Keep this key file secure and backed up!")
        return key.decode()

    @staticmethod
    def load_key(key_file: str = '.fernet.key') -> bytes:
        """Load the Fernet key from a file."""
        if not os.path.exists(key_file):
            raise FileNotFoundError(
                f"Key file not found: {key_file}\n"
                f"Generate a key first with: python ACG_SaaS_Uploader generate-key"
            )
        with open(key_file, 'rb') as f:
            return f.read()

    @staticmethod
    def encrypt_value(value: str, key: bytes) -> str:
        """Encrypt a string value."""
        f = Fernet(key)
        encrypted = f.encrypt(value.encode())
        return encrypted.decode()

    @staticmethod
    def decrypt_value(encrypted_value: str, key: bytes) -> str:
        """Decrypt an encrypted string value."""
        f = Fernet(key)
        try:
            decrypted = f.decrypt(encrypted_value.encode())
            return decrypted.decode()
        except InvalidToken:
            raise ValueError("Invalid encryption key or corrupted encrypted value")

    @staticmethod
    def encrypt_config(config_file: str = 'config.ini', key_file: str = '.fernet.key') -> None:
        """Encrypt api_key and tenant in the config file."""
        if not os.path.exists(config_file):
            logging.info(f"✗ Error: Config file not found: {config_file}")
            return

        key = ConfigEncryption.load_key(key_file)
        config = ConfigParser()
        config.read(config_file)

        if not config.has_section('PA_SAAS'):
            logging.info("✗ Error: PA_SAAS section not found in config.ini")
            return

        # Check if already encrypted
        if config.has_option('PA_SAAS', 'encrypted') and config.get('PA_SAAS', 'encrypted') == 'true':
            logging.info("⚠ Configuration is already encrypted")
            return

        api_key = config.get('PA_SAAS', 'api_key')
        tenant = config.get('PA_SAAS', 'tenant')

        # Encrypt the values
        try:
            encrypted_api_key = ConfigEncryption.encrypt_value(api_key, key)
            encrypted_tenant = ConfigEncryption.encrypt_value(tenant, key)

            # Update config
            config.set('PA_SAAS', 'api_key', encrypted_api_key)
            config.set('PA_SAAS', 'tenant', encrypted_tenant)
            config.set('PA_SAAS', 'encrypted', 'true')

            # Save config
            with open(config_file, 'w') as f:
                config.write(f)

            logging.info(f"✓ Configuration encrypted successfully")
            logging.info(f"  - api_key: encrypted")
            logging.info(f"  - tenant: encrypted")
        except Exception as e:
            logging.info(f"✗ Encryption failed: {e}")

    @staticmethod
    def load_config(config_file: str = 'config.ini', key_file: str = '.fernet.key') -> ConfigParser:
        """Load config and decrypt if necessary."""
        if not os.path.exists(config_file):
            raise FileNotFoundError(f"Config file not found: {config_file}")

        config = ConfigParser()
        config.read(config_file)

        if not config.has_section('PA_SAAS'):
            raise ValueError(f"PA_SAAS section not found in {config_file}")

        # Check if config is encrypted
        if config.has_option('PA_SAAS', 'encrypted') and config.get('PA_SAAS', 'encrypted') == 'true':
            try:
                key = ConfigEncryption.load_key(key_file)

                # Decrypt values
                encrypted_api_key = config.get('PA_SAAS', 'api_key')
                encrypted_tenant = config.get('PA_SAAS', 'tenant')

                api_key = ConfigEncryption.decrypt_value(encrypted_api_key, key)
                tenant = ConfigEncryption.decrypt_value(encrypted_tenant, key)

                # Update config in memory (don't save)
                config.set('PA_SAAS', 'api_key', api_key)
                config.set('PA_SAAS', 'tenant', tenant)

            except Exception as e:
                raise Exception(f"Failed to decrypt configuration: {e}")

        return config


class TM1APIClient:
    """Client for interacting with IBM Planning Analytics TM1 API."""

    def __init__(self, api_key: str, tenant: str, host_url: str, database: str):
        self.api_key = api_key
        self.tenant = tenant
        self.host_url = host_url.rstrip('/')
        self.database = database
        self.session = requests.Session()
        self._authenticate()

    def _authenticate(self) -> None:
        """Authenticate and establish session with PA."""
        auth_url = f"{self.host_url}/api/{self.tenant}/v0/rolemgmt/v1/users/me"

        # Create basic auth header with API key
        credentials = f"apikey:{self.api_key}"
        encoded_credentials = base64.b64encode(credentials.encode('utf-8')).decode('utf-8')

        headers = {
            "Authorization": f"Basic {encoded_credentials}"
        }

        try:
            response = self.session.get(auth_url, headers=headers)
            response.raise_for_status()
            logging.info(f"✓ Authentication successful")
        except requests.exceptions.RequestException as e:
            raise Exception(f"Authentication failed: {e}")

    def create_folder(self, folder_name: str, parent_path: str = "Files") -> bool:
        """
        Create a folder in TM1. Handles nested paths with '/' separator.

        Args:
            folder_name: Folder name or path (e.g., "Folder1" or "Folder1/Folder2/Folder3")
            parent_path: Parent path in TM1

        Returns:
            True if successful, False otherwise
        """
        # Check if folder_name contains nested paths
        if '/' in folder_name:
            return self._create_nested_folders(folder_name, parent_path)
        else:
            return self._create_single_folder(folder_name, parent_path)

    def _create_nested_folders(self, folder_path: str, parent_path: str = "Files") -> bool:
        """
        Create nested folder structure from a path string.

        Args:
            folder_path: Path with '/' separators (e.g., "Folder1/Folder2/Folder3")
            parent_path: Starting parent path

        Returns:
            True if all folders created successfully, False otherwise
        """
        # Split path and remove empty strings
        folders = [f.strip() for f in folder_path.split('/') if f.strip()]

        if not folders:
            logging.info("✗ Empty folder path provided")
            return False

        logging.info(f"📁 Creating nested folder structure: {folder_path}")

        current_path = parent_path

        # Create each folder in sequence
        for i, folder in enumerate(folders):
            full_path = '/'.join(folders[:i+1])
            logging.info(f"  Creating folder {i+1}/{len(folders)}: {folder} at {current_path}")

            if not self._create_single_folder(folder, current_path):
                logging.info(f"✗ Failed to create folder structure at: {full_path}")
                return False

            # Update current path for next iteration
            current_path = f"{current_path}/{folder}"

        logging.info(f"✓ Successfully created nested folder structure: {folder_path}")
        return True

    def _build_contents_path(self, path: str) -> str:
        """
        Build the Contents() chain for a path.
        Example: 'Files/Data/Import' -> "Contents('Files')/Contents('Data')/Contents('Import')"
        """
        if not path:
            return ""

        folders = path.split('/')
        contents_chain = "/".join([f"Contents('{folder}')" for folder in folders])
        return contents_chain

    def _create_single_folder(self, folder_name: str, parent_path: str = "Files") -> bool:
        """Create a single folder in TM1."""
        # Build the proper Contents() chain for the parent path
        contents_path = self._build_contents_path(parent_path)
        folder_url = f"{self.host_url}/api/{self.tenant}/v0/tm1/{self.database}/api/v1/{contents_path}/Contents"

        payload = {
            "@odata.type": "#ibm.tm1.api.v1.Folder",
            "Name": folder_name
        }

        headers = {
            "Content-Type": "application/json"
        }

        try:
            response = self.session.post(folder_url, json=payload, headers=headers)
            response.raise_for_status()
            logging.info(f"✓ Folder '{folder_name}' created successfully in '{parent_path}'")
            return True
        except requests.exceptions.HTTPError as e:
            if response.status_code == 409:
                logging.info(f"⚠ Folder '{folder_name}' already exists in '{parent_path}'")
                return True
            else:
                logging.info(f"✗ Failed to create folder '{folder_name}': {e}")
                if hasattr(response, 'text'):
                    logging.info(f"  Response: {response.text}")
                return False
        except requests.exceptions.RequestException as e:
            logging.info(f"✗ Request failed: {e}")
            return False

    def upload_file_from_path(self, folder_name: str, file_path: str,
                              parent_path: str = "Files",
                              compress: bool = False,
                              compress_transfer: bool = False) -> bool:
        """
        Read a file from disk and upload it to TM1.

        Args:
            folder_name: Target folder name or nested path (e.g., "Folder1/Folder2")
            file_path: Path to file on disk
            parent_path: Parent path in TM1
            compress: Store file compressed on TM1 (adds .gz extension)
            compress_transfer: Compress during transfer only (stored uncompressed on TM1)

        Returns:
            True if successful, False otherwise
        """
        file_name = os.path.basename(file_path)

        try:
            with open(file_path, 'rb') as f:
                content = f.read()
            original_size_kb = len(content) / 1024
            logging.info(f"✓ Read file '{file_path}' ({original_size_kb:.2f} KB)")
        except FileNotFoundError:
            logging.info(f"✗ File not found: {file_path}")
            return False
        except Exception as e:
            logging.info(f"✗ Failed to read file: {e}")
            return False

        # Handle compression options
        content_to_upload = content
        upload_file_name = file_name

        if compress and compress_transfer:
            logging.info("⚠ Both --compress and --compress-transfer specified. Using --compress-transfer (recommended)")
            compress = False

        if compress:
            # Store compressed on TM1
            logging.info(f"🗜 Compressing file for storage...")
            compressed_content = FileCompression.compress(content)
            compressed_size_kb = len(compressed_content) / 1024
            compression_ratio = (1 - compressed_size_kb / original_size_kb) * 100
            logging.info(f"✓ Compressed: {original_size_kb:.2f} KB → {compressed_size_kb:.2f} KB ({compression_ratio:.1f}% reduction)")

            content_to_upload = compressed_content
            # Add .gz extension if not already present
            if not upload_file_name.endswith('.gz'):
                upload_file_name = upload_file_name + '.gz'
            logging.info(f"ℹ File will be stored as: {upload_file_name}")

        elif compress_transfer:
            # Compress for transfer, decompress before storage
            logging.info(f"🗜 Compressing for transfer (will be stored uncompressed)...")
            compressed_content = FileCompression.compress(content)
            compressed_size_kb = len(compressed_content) / 1024
            compression_ratio = (1 - compressed_size_kb / original_size_kb) * 100
            logging.info(f"✓ Transfer size: {original_size_kb:.2f} KB → {compressed_size_kb:.2f} KB ({compression_ratio:.1f}% reduction)")

            # Decompress before uploading to API
            content_to_upload = content  # Store original (uncompressed)
            upload_file_name = file_name  # Keep original name
            logging.info(f"ℹ File will be stored uncompressed as: {upload_file_name}")

        # Determine final folder path for upload
        if '/' in folder_name:
            # For nested paths, the final folder is the last segment
            final_folder = folder_name.split('/')[-1]
            # Build the parent path including all but the last folder
            upload_parent_path = f"{parent_path}/{'/'.join(folder_name.split('/')[:-1])}"
        else:
            final_folder = folder_name
            upload_parent_path = parent_path

        return self._create_and_upload_file(
            folder_name=final_folder,
            file_name=upload_file_name,
            content=content_to_upload,
            parent_path=upload_parent_path
        )

    def download_file(self, folder_name: str, file_name: str,
                     output_path: str = ".", parent_path: str = "Files",
                     decompress: bool = False) -> bool:
        """
        Download a file from TM1.

        Args:
            folder_name: Source folder name or nested path
            file_name: Name of the file to download
            output_path: Local directory to save the file
            parent_path: Parent path in TM1
            decompress: Whether to decompress if file is gzip compressed

        Returns:
            True if successful, False otherwise
        """
        # Determine final folder path
        if '/' in folder_name:
            final_folder = folder_name.split('/')[-1]
            download_parent_path = f"{parent_path}/{'/'.join(folder_name.split('/')[:-1])}"
        else:
            final_folder = folder_name
            download_parent_path = parent_path

        # Build the proper Contents() chain
        parent_contents_path = self._build_contents_path(download_parent_path)
        folder_contents_path = f"{parent_contents_path}/Contents('{final_folder}')"

        file_contents_url = f"{self.host_url}/api/{self.tenant}/v0/tm1/{self.database}/api/v1/{folder_contents_path}/Contents('{file_name}')/Content"

        try:
            response = self.session.get(file_contents_url)
            response.raise_for_status()
            content = response.content

            downloaded_size_kb = len(content) / 1024
            logging.info(f"✓ Downloaded '{file_name}' ({downloaded_size_kb:.2f} KB)")

            # Check if we should decompress
            output_file_name = file_name
            if decompress and FileCompression.is_compressed(content):
                logging.info(f"📦 Decompressing file...")
                try:
                    content = FileCompression.decompress(content)
                    decompressed_size_kb = len(content) / 1024
                    logging.info(f"✓ Decompressed: {downloaded_size_kb:.2f} KB → {decompressed_size_kb:.2f} KB")

                    # Remove .gz extension if present
                    if output_file_name.endswith('.gz'):
                        output_file_name = output_file_name[:-3]
                except ValueError as e:
                    logging.info(f"⚠ Warning: {e}, saving as-is")

            # Ensure output directory exists
            os.makedirs(output_path, exist_ok=True)

            # Save file
            output_file_path = os.path.join(output_path, output_file_name)
            with open(output_file_path, 'wb') as f:
                f.write(content)

            logging.info(f"✓ File saved to: {output_file_path}")
            return True

        except requests.exceptions.HTTPError as e:
            if response.status_code == 404:
                logging.info(f"✗ File not found: {file_name}")
            else:
                logging.info(f"✗ Failed to download file: {e}")
                if hasattr(response, 'text'):
                    logging.info(f"  Response: {response.text}")
            return False
        except requests.exceptions.RequestException as e:
            logging.info(f"✗ Request failed: {e}")
            return False
        except Exception as e:
            logging.info(f"✗ Failed to save file: {e}")
            return False

    def create_and_upload_file(self, folder_name: str, file_name: str,
                               content: str, parent_path: str = "Files") -> bool:
        """Create a document and upload string content to TM1."""
        return self._create_and_upload_file(
            folder_name=folder_name,
            file_name=file_name,
            content=content.encode('utf-8'),
            parent_path=parent_path
        )

    def _create_and_upload_file(self, folder_name: str, file_name: str,
                                content: bytes, parent_path: str = "Files") -> bool:
        """Create a document and upload content to TM1."""
        # Build the proper Contents() chain
        parent_contents_path = self._build_contents_path(parent_path)
        folder_contents_path = f"{parent_contents_path}/Contents('{folder_name}')"

        # Create the document
        create_file_url = f"{self.host_url}/api/{self.tenant}/v0/tm1/{self.database}/api/v1/{folder_contents_path}/Contents"

        payload = {
            "@odata.type": "#ibm.tm1.api.v1.Document",
            "Name": file_name
        }

        headers = {
            "Content-Type": "application/json"
        }

        try:
            response = self.session.post(create_file_url, json=payload, headers=headers)
            response.raise_for_status()
            logging.info(f"✓ File '{file_name}' created successfully")
        except requests.exceptions.HTTPError as e:
            # Handle both 409 and 400 errors that indicate file already exists
            if response.status_code in [400, 409]:
                try:
                    error_msg = response.json().get('error', {}).get('message', '')
                except:
                    error_msg = response.text

                if 'already exists' in error_msg.lower():
                    logging.info(f"⚠ File '{file_name}' already exists, will update content")
                else:
                    logging.info(f"✗ Failed to create file: {e}")
                    logging.info(f"  Response: {response.text}")
                    return False
            else:
                logging.info(f"✗ Failed to create file: {e}")
                logging.info(f"  Response: {response.text}")
                return False
        except requests.exceptions.RequestException as e:
            logging.info(f"✗ Request failed: {e}")
            return False

        # Upload file contents
        file_contents_url = f"{self.host_url}/api/{self.tenant}/v0/tm1/{self.database}/api/v1/{folder_contents_path}/Contents('{file_name}')/Content"

        headers = {
            "Content-Type": "application/octet-stream"
        }

        try:
            response = self.session.put(file_contents_url, data=content, headers=headers)
            response.raise_for_status()
            logging.info(f"✓ Content uploaded to '{file_name}' successfully")
            return True
        except requests.exceptions.RequestException as e:
            logging.info(f"✗ Failed to upload content: {e}")
            if hasattr(response, 'text'):
                logging.info(f"  Response: {response.text}")
            return False

    def close(self) -> None:
        """Close the session."""
        self.session.close()


def main(cfg: ConfigParser, args: dict) -> int:
    """Main execution function. Returns exit code."""
    start_time = time.time()

    logging.info(f"Arguments: {args}")

    # Handle key generation
    if args['generate-key']:
        output_file = args.get('--output', '.fernet.key')
        try:
            ConfigEncryption.generate_key(output_file)
            return 0
        except Exception as e:
            logging.info(f"✗ Failed to generate key: {e}")
            return 1

    # Handle config encryption
    if args['encrypt-config']:
        key_file = args.get('--key-file', '.fernet.key')
        config_file = args.get('--config', 'config.ini')
        try:
            ConfigEncryption.encrypt_config(config_file=config_file, key_file=key_file)
            return 0
        except Exception as e:
            logging.info(f"✗ Failed to encrypt config: {e}")
            return 1

    # Validate required config values
    try:
        api_key = cfg.get('PA_SAAS', 'api_key')
        tenant_id = cfg.get('PA_SAAS', 'tenant')
        host_url = cfg.get('PA_SAAS', 'host')
        database = cfg.get('PA_SAAS', 'database')
    except Exception as e:
        logging.info(f"✗ Error reading configuration: {e}")
        return 1

    # Initialize client (automatically authenticates)
    try:
        client = TM1APIClient(
            api_key=api_key,
            tenant=tenant_id,
            host_url=host_url,
            database=database
        )
    except Exception as e:
        logging.info(f"✗ Failed to initialize client: {e}")
        return 1

    parent_path = args.get('--parent', 'Files')
    success = False

    try:
        if args['create-folder']:
            # Create folder (supports nested paths)
            folder_name = args['<folder_name>']
            success = client.create_folder(folder_name=folder_name, parent_path=parent_path)

        elif args['upload']:
            # Upload file
            file_path = args['<file_path>']
            folder_name = args['<folder_name>']
            compress = args.get('--compress', False)
            compress_transfer = args.get('--compress-transfer', False)

            # Create folder if it doesn't exist (supports nested paths)
            client.create_folder(folder_name=folder_name, parent_path=parent_path)

            # Upload the file
            success = client.upload_file_from_path(
                folder_name=folder_name,
                file_path=file_path,
                parent_path=parent_path,
                compress=compress,
                compress_transfer=compress_transfer
            )

        elif args['download']:
            # Download file
            file_name = args['<file_name>']
            folder_name = args['<folder_name>']
            output_path = args.get('--output', '.')
            decompress = args.get('--decompress', False)

            success = client.download_file(
                folder_name=folder_name,
                file_name=file_name,
                output_path=output_path,
                parent_path=parent_path,
                decompress=decompress
            )

        elapsed_time = time.time() - start_time
        logging.info(f"⏱ Operation completed in {elapsed_time:.2f} seconds")
    finally:
        client.close()

    return 0 if success else 1


def resolve_paths():
    if getattr(sys, 'frozen', False):
        source_path = os.path.dirname(sys.executable)
        app_path = getattr(sys, '_MEIPASS', source_path)
    else:
        source_path = os.path.abspath(os.path.dirname(__file__))
        app_path = source_path
    log_file = os.path.join(source_path, APP_NAME + '.log')
    return app_path, source_path, log_file

def get_file_version(app_path):
    try:
        with open(os.path.join(app_path, 'app_version.txt'), 'r') as file:
            for line in file:
                match = re.search(r"FileVersion',\s*'([\d.]+)'", line)
                if match:
                    return match.group(1)
    except:
        return "Unknown"


def get_year(app_path):
    try:
        with open(os.path.join(app_path, 'app_year.txt'), 'r') as file:
            return file.read().strip()
    except:
        return "Unknown"


def setup_logging(log_file: str):
    logger = logging.getLogger()
    logger.setLevel(logging.INFO)

    file_handler = TimedRotatingFileHandler(log_file, when='midnight', backupCount=7, encoding='utf-8')
    file_handler.setFormatter(logging.Formatter("%(asctime)s - %(levelname)s - %(message)s"))

    stream_handler = logging.StreamHandler(sys.stdout)
    stream_handler.setFormatter(logging.Formatter("%(asctime)s - %(levelname)s - %(message)s"))

    logger.addHandler(file_handler)
    logger.addHandler(stream_handler)


if __name__ == '__main__':
    try:
        app_path, source_path, log_file = resolve_paths()
        setup_logging(log_file)
        version = get_file_version(app_path)
        year = get_year(app_path)
        logging.info(f"{APP_NAME} Version: {version} | Year: {year}")
        copyright = (
            f"{APP_NAME}\nVersion:{version}\n© {year} Application Consulting Group, Inc."
        )
        args = docopt(__doc__, version=copyright)

        # Load config (with decryption if needed)
        key_file = args.get('--key-file', '.fernet.key')
        config_file = args.get('--config', 'config.ini')

        config = ConfigEncryption.load_config(config_file=config_file, key_file=key_file)

        exit_code = main(cfg=config, args=args)
        sys.exit(exit_code)
    except KeyboardInterrupt:
        logging.info("\n✗ Operation cancelled by user")
        sys.exit(130)
    except Exception as e:
        logging.info(f"✗ Fatal error: {e}")
        sys.exit(1)
