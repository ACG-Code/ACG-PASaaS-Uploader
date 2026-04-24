"""
Unit tests for ACG_SaaS_Uploader (main.py)

Run tests:
    pytest test_main.py -v
    pytest test_main.py -v --cov=main --cov-report=html
    pytest test_main.py -v -k "test_compression"
"""

import os
import sys
import tempfile
import gzip
from configparser import ConfigParser
from unittest.mock import Mock, MagicMock, patch, mock_open
import requests
import pytest

# Import the module to test
sys.path.insert(0, os.path.dirname(__file__))
import main
from main import FileCompression, ConfigEncryption, TM1APIClient, upload_directory, Debouncer, UploadHandler


class TestFileCompression:
    """Tests for FileCompression class."""

    def test_compress_basic(self):
        """Test basic compression."""
        content = b"Hello World! " * 1000
        compressed = FileCompression.compress(content)

        assert len(compressed) < len(content)
        assert isinstance(compressed, bytes)

    def test_compress_with_level(self):
        """Test compression with different levels."""
        content = b"Test data " * 1000

        compressed_fast = FileCompression.compress(content, compression_level=1)
        compressed_max = FileCompression.compress(content, compression_level=9)

        # Higher compression should produce smaller files
        assert len(compressed_max) <= len(compressed_fast)

    def test_decompress_basic(self):
        """Test basic decompression."""
        original = b"Hello World! " * 1000
        compressed = FileCompression.compress(original)
        decompressed = FileCompression.decompress(compressed)

        assert decompressed == original

    def test_decompress_invalid_data(self):
        """Test decompression with invalid data."""
        invalid_data = b"This is not compressed data"

        with pytest.raises(ValueError, match="not a valid gzip"):
            FileCompression.decompress(invalid_data)

    def test_is_compressed_true(self):
        """Test is_compressed with valid gzip data."""
        content = b"Test data"
        compressed = gzip.compress(content)

        assert FileCompression.is_compressed(compressed) is True

    def test_is_compressed_false(self):
        """Test is_compressed with uncompressed data."""
        content = b"Test data"

        assert FileCompression.is_compressed(content) is False

    def test_is_compressed_empty(self):
        """Test is_compressed with empty data."""
        assert FileCompression.is_compressed(b"") is False

    def test_is_compressed_short(self):
        """Test is_compressed with data shorter than 2 bytes."""
        assert FileCompression.is_compressed(b"x") is False

    def test_compress_decompress_roundtrip(self):
        """Test compress/decompress roundtrip with various data."""
        test_cases = [
            b"",  # Empty
            b"x",  # Single byte
            b"Hello World",  # Short text
            b"A" * 10000,  # Repetitive data
            bytes(range(256)) * 100,  # Binary data
        ]

        for original in test_cases:
            compressed = FileCompression.compress(original)
            decompressed = FileCompression.decompress(compressed)
            assert decompressed == original


class TestConfigEncryption:
    """Tests for ConfigEncryption class."""

    def test_generate_key(self, tmp_path):
        """Test key generation."""
        key_file = tmp_path / "test.key"
        key = ConfigEncryption.generate_key(str(key_file))

        assert key_file.exists()
        assert len(key_file.read_bytes()) > 0
        assert isinstance(key, str)

    def test_load_key(self, tmp_path):
        """Test loading existing key."""
        key_file = tmp_path / "test.key"
        ConfigEncryption.generate_key(str(key_file))

        loaded_key = ConfigEncryption.load_key(str(key_file))
        assert isinstance(loaded_key, bytes)
        assert len(loaded_key) > 0

    def test_load_key_not_found(self):
        """Test loading non-existent key."""
        with pytest.raises(FileNotFoundError, match="Key file not found"):
            ConfigEncryption.load_key("nonexistent.key")

    def test_encrypt_decrypt_value(self, tmp_path):
        """Test encrypt/decrypt roundtrip."""
        key_file = tmp_path / "test.key"
        ConfigEncryption.generate_key(str(key_file))
        key = ConfigEncryption.load_key(str(key_file))

        original = "secret_value_123"
        encrypted = ConfigEncryption.encrypt_value(original, key)
        decrypted = ConfigEncryption.decrypt_value(encrypted, key)

        assert encrypted != original
        assert decrypted == original

    def test_decrypt_with_wrong_key(self, tmp_path):
        """Test decryption with wrong key."""
        key_file1 = tmp_path / "key1.key"
        key_file2 = tmp_path / "key2.key"

        ConfigEncryption.generate_key(str(key_file1))
        ConfigEncryption.generate_key(str(key_file2))

        key1 = ConfigEncryption.load_key(str(key_file1))
        key2 = ConfigEncryption.load_key(str(key_file2))

        encrypted = ConfigEncryption.encrypt_value("secret", key1)

        with pytest.raises(ValueError, match="Invalid encryption key"):
            ConfigEncryption.decrypt_value(encrypted, key2)

    def test_encrypt_config(self, tmp_path):
        """Test config file encryption."""
        config_file = tmp_path / "config.ini"
        key_file = tmp_path / "test.key"

        # Create test config
        config = ConfigParser()
        config['PA_SAAS'] = {
            'api_key': 'test_api_key',
            'tenant': 'test_tenant',
            'host': 'https://test.com',
            'database': 'tm1'
        }
        with open(config_file, 'w') as f:
            config.write(f)

        # Generate key and encrypt
        ConfigEncryption.generate_key(str(key_file))
        ConfigEncryption.encrypt_config(str(config_file), str(key_file))

        # Verify encryption
        encrypted_config = ConfigParser()
        encrypted_config.read(config_file)

        assert encrypted_config.get('PA_SAAS', 'encrypted') == 'true'
        assert encrypted_config.get('PA_SAAS', 'api_key') != 'test_api_key'
        assert encrypted_config.get('PA_SAAS', 'tenant') != 'test_tenant'

    def test_load_config_unencrypted(self, tmp_path):
        """Test loading unencrypted config."""
        config_file = tmp_path / "config.ini"

        config = ConfigParser()
        config['PA_SAAS'] = {
            'api_key': 'test_api_key',
            'tenant': 'test_tenant',
            'host': 'https://test.com',
            'database': 'tm1'
        }
        with open(config_file, 'w') as f:
            config.write(f)

        loaded_config = ConfigEncryption.load_config(str(config_file))

        assert loaded_config.get('PA_SAAS', 'api_key') == 'test_api_key'
        assert loaded_config.get('PA_SAAS', 'tenant') == 'test_tenant'

    def test_load_config_encrypted(self, tmp_path):
        """Test loading encrypted config."""
        config_file = tmp_path / "config.ini"
        key_file = tmp_path / "test.key"

        # Create and encrypt config
        config = ConfigParser()
        config['PA_SAAS'] = {
            'api_key': 'test_api_key',
            'tenant': 'test_tenant',
            'host': 'https://test.com',
            'database': 'tm1'
        }
        with open(config_file, 'w') as f:
            config.write(f)

        ConfigEncryption.generate_key(str(key_file))
        ConfigEncryption.encrypt_config(str(config_file), str(key_file))

        # Load encrypted config
        loaded_config = ConfigEncryption.load_config(str(config_file), str(key_file))

        assert loaded_config.get('PA_SAAS', 'api_key') == 'test_api_key'
        assert loaded_config.get('PA_SAAS', 'tenant') == 'test_tenant'

    def test_encrypt_config_already_encrypted(self, tmp_path, capsys):
        """Test encrypting already encrypted config."""
        config_file = tmp_path / "config.ini"
        key_file = tmp_path / "test.key"

        # Create and encrypt config
        config = ConfigParser()
        config['PA_SAAS'] = {
            'api_key': 'test_api_key',
            'tenant': 'test_tenant',
            'encrypted': 'true'
        }
        with open(config_file, 'w') as f:
            config.write(f)

        ConfigEncryption.generate_key(str(key_file))
        ConfigEncryption.encrypt_config(str(config_file), str(key_file))

        # Should not re-encrypt

    def test_load_config_named_profile(self, tmp_path):
        """Test loading a named profile section."""
        config_file = tmp_path / "config.ini"

        config = ConfigParser()
        config['PA_SAAS'] = {'api_key': 'default_key', 'tenant': 'default', 'host': 'https://default.com', 'database': 'tm1'}
        config['prod'] = {'api_key': 'prod_key', 'tenant': 'prod_tenant', 'host': 'https://prod.com', 'database': 'tm1'}
        config['dev'] = {'api_key': 'dev_key', 'tenant': 'dev_tenant', 'host': 'https://dev.com', 'database': 'tm1'}
        with open(config_file, 'w') as f:
            config.write(f)

        prod_config = ConfigEncryption.load_config(str(config_file), section='prod')
        dev_config = ConfigEncryption.load_config(str(config_file), section='dev')

        assert prod_config.get('prod', 'api_key') == 'prod_key'
        assert dev_config.get('dev', 'api_key') == 'dev_key'

    def test_load_config_missing_profile_raises(self, tmp_path):
        """Test that a missing profile raises ValueError."""
        config_file = tmp_path / "config.ini"
        config = ConfigParser()
        config['PA_SAAS'] = {'api_key': 'k', 'tenant': 't', 'host': 'h', 'database': 'd'}
        with open(config_file, 'w') as f:
            config.write(f)

        with pytest.raises(ValueError, match=r'\[staging\]'):
            ConfigEncryption.load_config(str(config_file), section='staging')

    def test_encrypt_config_named_profile(self, tmp_path):
        """Test encrypting a named profile section only."""
        config_file = tmp_path / "config.ini"
        key_file = tmp_path / "test.key"

        config = ConfigParser()
        config['PA_SAAS'] = {'api_key': 'default_key', 'tenant': 'default_tenant', 'host': 'h', 'database': 'd'}
        config['prod'] = {'api_key': 'prod_key', 'tenant': 'prod_tenant', 'host': 'h', 'database': 'd'}
        with open(config_file, 'w') as f:
            config.write(f)

        ConfigEncryption.generate_key(str(key_file))
        ConfigEncryption.encrypt_config(str(config_file), str(key_file), section='prod')

        result = ConfigParser()
        result.read(config_file)

        # prod section encrypted
        assert result.get('prod', 'encrypted') == 'true'
        assert result.get('prod', 'api_key') != 'prod_key'
        # PA_SAAS section untouched
        assert not result.has_option('PA_SAAS', 'encrypted')
        assert result.get('PA_SAAS', 'api_key') == 'default_key'


class TestTM1APIClient:
    """Tests for TM1APIClient class."""

    @patch('main.requests.Session')
    def test_authenticate_success(self, mock_session_class):
        """Test successful authentication."""
        mock_session = MagicMock()
        mock_response = MagicMock()
        mock_response.raise_for_status.return_value = None
        mock_session.get.return_value = mock_response
        mock_session_class.return_value = mock_session

        client = TM1APIClient(
            api_key="test_key",
            tenant="test_tenant",
            host_url="https://test.com",
            database="tm1"
        )

        assert client.api_key == "test_key"
        assert client.tenant == "test_tenant"
        mock_session.get.assert_called_once()

    @patch('main.requests.Session')
    def test_authenticate_failure(self, mock_session_class):
        """Test authentication failure."""
        mock_session = MagicMock()
        mock_session.get.side_effect = requests.exceptions.RequestException("Auth failed")
        mock_session_class.return_value = mock_session

        with pytest.raises(Exception, match="Authentication failed"):
            TM1APIClient(
                api_key="bad_key",
                tenant="test_tenant",
                host_url="https://test.com",
                database="tm1"
            )

    @patch('main.requests.Session')
    def test_build_contents_path(self, mock_session_class):
        """Test building Contents() path."""
        mock_session = MagicMock()
        mock_response = MagicMock()
        mock_session.get.return_value = mock_response
        mock_session_class.return_value = mock_session

        client = TM1APIClient("key", "tenant", "https://test.com", "tm1")

        # Test single folder
        path = client._build_contents_path("Files")
        assert path == "Contents('Files')"

        # Test nested path
        path = client._build_contents_path("Files/Data/Import")
        assert path == "Contents('Files')/Contents('Data')/Contents('Import')"

        # Test empty path
        path = client._build_contents_path("")
        assert path == ""

    @patch('main.requests.Session')
    def test_create_single_folder_success(self, mock_session_class):
        """Test creating a single folder successfully."""
        mock_session = MagicMock()
        mock_response = MagicMock()
        mock_response.raise_for_status.return_value = None
        mock_session.get.return_value = mock_response
        mock_session.post.return_value = mock_response
        mock_session_class.return_value = mock_session

        client = TM1APIClient("key", "tenant", "https://test.com", "tm1")
        result = client._create_single_folder("TestFolder", "Files")

        assert result is True
        mock_session.post.assert_called_once()

    @patch('main.requests.Session')
    def test_create_single_folder_already_exists(self, mock_session_class):
        """Test creating a folder that already exists."""
        mock_session = MagicMock()
        mock_auth_response = MagicMock()
        mock_session.get.return_value = mock_auth_response

        mock_post_response = MagicMock()
        mock_post_response.status_code = 409
        http_error = requests.exceptions.HTTPError("Conflict")
        http_error.response = mock_post_response
        mock_post_response.raise_for_status.side_effect = http_error
        mock_session.post.return_value = mock_post_response
        mock_session_class.return_value = mock_session

        client = TM1APIClient("key", "tenant", "https://test.com", "tm1")
        result = client._create_single_folder("TestFolder", "Files")

        assert result is True  # Should still return True for existing folders

    @patch('main.requests.Session')
    def test_create_nested_folders(self, mock_session_class):
        """Test creating nested folder structure."""
        mock_session = MagicMock()
        mock_response = MagicMock()
        mock_response.raise_for_status.return_value = None
        mock_session.get.return_value = mock_response
        mock_session.post.return_value = mock_response
        mock_session_class.return_value = mock_session

        client = TM1APIClient("key", "tenant", "https://test.com", "tm1")
        result = client._create_nested_folders("Folder1/Folder2/Folder3", "Files")

        assert result is True
        assert mock_session.post.call_count == 3

    @patch('main.requests.Session')
    def test_upload_file_from_path(self, mock_session_class, tmp_path):
        """Test uploading a file."""
        # Create test file
        test_file = tmp_path / "test.csv"
        test_file.write_text("col1,col2\nval1,val2")

        mock_session = MagicMock()
        mock_response = MagicMock()
        mock_response.raise_for_status.return_value = None
        mock_session.get.return_value = mock_response
        mock_session.post.return_value = mock_response
        mock_session.put.return_value = mock_response
        mock_session_class.return_value = mock_session

        client = TM1APIClient("key", "tenant", "https://test.com", "tm1")
        result = client.upload_file_from_path("TestFolder", str(test_file), "Files")

        assert result is True
        assert mock_session.post.call_count >= 1
        assert mock_session.put.call_count == 1

    @patch('main.requests.Session')
    def test_upload_file_with_compression(self, mock_session_class, tmp_path):
        """Test uploading a file with compression."""
        # Create test file
        test_file = tmp_path / "test.csv"
        test_content = "col1,col2\n" + "data,data\n" * 1000
        test_file.write_text(test_content)

        mock_session = MagicMock()
        mock_response = MagicMock()
        mock_response.raise_for_status.return_value = None
        mock_session.get.return_value = mock_response
        mock_session.post.return_value = mock_response
        mock_session.put.return_value = mock_response
        mock_session_class.return_value = mock_session

        client = TM1APIClient("key", "tenant", "https://test.com", "tm1")
        result = client.upload_file_from_path(
            "TestFolder",
            str(test_file),
            "Files",
            compress=True
        )

        assert result is True
        # Verify the file was uploaded with .gz extension
        post_call_args = mock_session.post.call_args_list[-1]
        assert '.gz' in str(post_call_args)

    @patch('main.requests.Session')
    def test_download_file(self, mock_session_class, tmp_path):
        """Test downloading a file."""
        mock_session = MagicMock()
        mock_auth_response = MagicMock()
        mock_session.get.return_value = mock_auth_response

        # Mock download response
        mock_download_response = MagicMock()
        mock_download_response.raise_for_status.return_value = None
        mock_download_response.content = b"test content"

        def get_side_effect(*args, **kwargs):
            if 'Content' in args[0]:
                return mock_download_response
            return mock_auth_response

        mock_session.get.side_effect = get_side_effect
        mock_session_class.return_value = mock_session

        client = TM1APIClient("key", "tenant", "https://test.com", "tm1")
        result = client.download_file(
            "TestFolder",
            "test.csv",
            output_path=str(tmp_path),
            parent_path="Files"
        )

        assert result is True
        downloaded_file = tmp_path / "test.csv"
        assert downloaded_file.exists()
        assert downloaded_file.read_bytes() == b"test content"

    @patch('main.requests.Session')
    def test_download_file_with_decompression(self, mock_session_class, tmp_path):
        """Test downloading and decompressing a file."""
        mock_session = MagicMock()
        mock_auth_response = MagicMock()

        # Create compressed content
        original_content = b"test content " * 100
        compressed_content = gzip.compress(original_content)

        mock_download_response = MagicMock()
        mock_download_response.raise_for_status.return_value = None
        mock_download_response.content = compressed_content

        def get_side_effect(*args, **kwargs):
            if 'Content' in args[0]:
                return mock_download_response
            return mock_auth_response

        mock_session.get.side_effect = get_side_effect
        mock_session_class.return_value = mock_session

        client = TM1APIClient("key", "tenant", "https://test.com", "tm1")
        result = client.download_file(
            "TestFolder",
            "test.csv.gz",
            output_path=str(tmp_path),
            parent_path="Files",
            decompress=True
        )

        assert result is True
        downloaded_file = tmp_path / "test.csv"
        assert downloaded_file.exists()
        assert downloaded_file.read_bytes() == original_content


class TestMainFunction:
    """Tests for main() function."""

    @patch('main.ConfigEncryption.generate_key')
    def test_main_generate_key(self, mock_generate_key):
        """Test main function with generate-key command."""
        mock_generate_key.return_value = "test_key"

        config = ConfigParser()
        args = {
            'generate-key': True,
            'encrypt-config': False,
            'upload': False,
            'download': False,
            'create-folder': False,
            '--output': '.fernet.key'
        }

        result = main.main(config, args)
        assert result == 0
        mock_generate_key.assert_called_once()

    @patch('main.ConfigEncryption.encrypt_config')
    def test_main_encrypt_config(self, mock_encrypt_config):
        """Test main function with encrypt-config command."""
        config = ConfigParser()
        args = {
            'generate-key': False,
            'encrypt-config': True,
            'upload': False,
            'download': False,
            'create-folder': False,
            '--key-file': '.fernet.key',
            '--config': 'config.ini'
        }

        result = main.main(config, args)
        assert result == 0
        mock_encrypt_config.assert_called_once()

    @patch('main.TM1APIClient')
    def test_main_create_folder(self, mock_client_class):
        """Test main function with create-folder command."""
        mock_client = MagicMock()
        mock_client.create_folder.return_value = True
        mock_client_class.return_value = mock_client

        config = ConfigParser()
        config['PA_SAAS'] = {
            'api_key': 'test_key',
            'tenant': 'test_tenant',
            'host': 'https://test.com',
            'database': 'tm1'
        }

        args = {
            'generate-key': False,
            'encrypt-config': False,
            'upload': False,
            'download': False,
            'create-folder': True,
            '<folder_name>': 'TestFolder',
            '--parent': 'Files',
            '--key-file': '.fernet.key',
            '--config': 'config.ini'
        }

        result = main.main(config, args)
        assert result == 0
        mock_client.create_folder.assert_called_once()

    @patch('main.TM1APIClient')
    def test_main_upload(self, mock_client_class, tmp_path):
        """Test main function with upload command."""
        # Create test file
        test_file = tmp_path / "test.csv"
        test_file.write_text("data")

        mock_client = MagicMock()
        mock_client.create_folder.return_value = True
        mock_client.upload_file_from_path.return_value = True
        mock_client_class.return_value = mock_client

        config = ConfigParser()
        config['PA_SAAS'] = {
            'api_key': 'test_key',
            'tenant': 'test_tenant',
            'host': 'https://test.com',
            'database': 'tm1'
        }

        args = {
            'generate-key': False,
            'encrypt-config': False,
            'upload': True,
            'download': False,
            'create-folder': False,
            '<file_path>': str(test_file),
            '<folder_name>': 'TestFolder',
            '--parent': 'Files',
            '--compress': False,
            '--compress-transfer': False,
            '--key-file': '.fernet.key',
            '--config': 'config.ini'
        }

        result = main.main(config, args)
        assert result == 0
        mock_client.upload_file_from_path.assert_called_once()

    @patch('main.TM1APIClient')
    def test_main_upload_directory(self, mock_client_class, tmp_path):
        """Test main() upload command with a directory path."""
        (tmp_path / "file1.csv").write_text("data1")
        (tmp_path / "file2.csv").write_text("data2")

        mock_client = MagicMock()
        mock_client.create_folder.return_value = True
        mock_client.upload_file_from_path.return_value = True
        mock_client_class.return_value = mock_client

        config = ConfigParser()
        config['PA_SAAS'] = {
            'api_key': 'test_key',
            'tenant': 'test_tenant',
            'host': 'https://test.com',
            'database': 'tm1'
        }

        args = {
            'generate-key': False,
            'encrypt-config': False,
            'upload': True,
            'download': False,
            'create-folder': False,
            '<file_path>': str(tmp_path),
            '<folder_name>': 'TestFolder',
            '--parent': 'Files',
            '--compress': False,
            '--compress-transfer': False,
            '--key-file': '.fernet.key',
            '--config': 'config.ini'
        }

        result = main.main(config, args)
        assert result == 0
        assert mock_client.upload_file_from_path.call_count == 2

    @patch('main.Observer')
    @patch('main.TM1APIClient')
    def test_main_watch(self, mock_client_class, mock_observer_class, tmp_path):
        """Test main() watch command starts an observer and exits cleanly on KeyboardInterrupt."""
        mock_client = MagicMock()
        mock_client_class.return_value = mock_client

        mock_observer = MagicMock()
        mock_observer.is_alive.side_effect = [True, KeyboardInterrupt]
        mock_observer_class.return_value = mock_observer

        config = ConfigParser()
        config['PA_SAAS'] = {
            'api_key': 'test_key',
            'tenant': 'test_tenant',
            'host': 'https://test.com',
            'database': 'tm1'
        }

        args = {
            'generate-key': False,
            'encrypt-config': False,
            'upload': False,
            'watch': True,
            'download': False,
            'create-folder': False,
            '<watch_path>': str(tmp_path),
            '<folder_name>': 'TestFolder',
            '--parent': 'Files',
            '--patterns': '*.csv',
            '--on-events': 'created,modified',
            '--compress': False,
            '--compress-transfer': False,
            '--recursive': False,
            '--debounce': '0.5',
            '--key-file': '.fernet.key',
            '--config': 'config.ini'
        }

        result = main.main(config, args)
        assert result == 0
        mock_observer.start.assert_called_once()
        mock_observer.stop.assert_called_once()

    @patch('main.TM1APIClient')
    def test_main_upload_with_profile(self, mock_client_class, tmp_path):
        """Named profile section is used instead of PA_SAAS."""
        test_file = tmp_path / "test.csv"
        test_file.write_text("data")

        mock_client = MagicMock()
        mock_client.create_folder.return_value = True
        mock_client.upload_file_from_path.return_value = True
        mock_client_class.return_value = mock_client

        config = ConfigParser()
        config['prod'] = {
            'api_key': 'prod_key',
            'tenant': 'prod_tenant',
            'host': 'https://prod.com',
            'database': 'tm1'
        }

        args = {
            'generate-key': False,
            'encrypt-config': False,
            'upload': True,
            'watch': False,
            'download': False,
            'create-folder': False,
            '<file_path>': str(test_file),
            '<folder_name>': 'TestFolder',
            '--parent': 'Files',
            '--compress': False,
            '--compress-transfer': False,
            '--key-file': '.fernet.key',
            '--config': 'config.ini'
        }

        result = main.main(config, args, section='prod')
        assert result == 0
        _, kwargs = mock_client_class.call_args
        assert kwargs['api_key'] == 'prod_key'
        assert kwargs['tenant'] == 'prod_tenant'


class TestDebouncer:
    """Tests for Debouncer class."""

    def test_fires_after_quiet_period(self):
        results = []
        d = Debouncer(wait=0.05)
        d.call('key', results.append, 'fired')
        import time; time.sleep(0.15)
        assert results == ['fired']

    def test_collapses_rapid_calls(self):
        results = []
        d = Debouncer(wait=0.1)
        for _ in range(5):
            d.call('key', results.append, 'fired')
        import time; time.sleep(0.25)
        assert results == ['fired']

    def test_independent_keys_fire_separately(self):
        results = []
        d = Debouncer(wait=0.05)
        d.call('a', results.append, 'a')
        d.call('b', results.append, 'b')
        import time; time.sleep(0.2)
        assert sorted(results) == ['a', 'b']

    def test_cancel_all_prevents_firing(self):
        results = []
        d = Debouncer(wait=0.2)
        d.call('key', results.append, 'fired')
        d.cancel_all()
        import time; time.sleep(0.35)
        assert results == []


class TestUploadHandler:
    """Tests for UploadHandler."""

    def _make_handler(self, tmp_path, patterns=None, on_events=None, debounce_wait=0.05, **kwargs):
        client = MagicMock()
        client.create_folder.return_value = True
        client.upload_file_from_path.return_value = True
        handler = UploadHandler(
            client=client,
            watch_path=str(tmp_path),
            folder_name='MyFolder',
            parent_path='Files',
            patterns=patterns or ['*'],
            on_events=on_events or {'created', 'modified'},
            compress=False,
            compress_transfer=False,
            debounce_wait=debounce_wait,
            **kwargs,
        )
        return handler, client

    def test_upload_triggered_on_matching_file(self, tmp_path):
        handler, client = self._make_handler(tmp_path)
        f = tmp_path / 'data.csv'
        f.write_text('x')
        handler._dispatch('created', str(f))
        import time; time.sleep(0.2)
        client.upload_file_from_path.assert_called_once()

    def test_pattern_filters_non_matching_file(self, tmp_path):
        handler, client = self._make_handler(tmp_path, patterns=['*.csv'])
        f = tmp_path / 'report.pdf'
        f.write_text('x')
        handler._dispatch('created', str(f))
        import time; time.sleep(0.2)
        client.upload_file_from_path.assert_not_called()

    def test_event_filter_blocks_unwanted_event(self, tmp_path):
        handler, client = self._make_handler(tmp_path, on_events={'created'})
        f = tmp_path / 'data.csv'
        f.write_text('x')
        handler._dispatch('modified', str(f))
        import time; time.sleep(0.2)
        client.upload_file_from_path.assert_not_called()

    def test_tm1_folder_root_file(self, tmp_path):
        handler, _ = self._make_handler(tmp_path)
        f = tmp_path / 'file.csv'
        assert handler._tm1_folder(str(f)) == 'MyFolder'

    def test_tm1_folder_subdirectory(self, tmp_path):
        handler, _ = self._make_handler(tmp_path)
        f = tmp_path / 'sub' / 'file.csv'
        assert handler._tm1_folder(str(f)) == 'MyFolder/sub'

    def test_tm1_folder_deep_subdirectory(self, tmp_path):
        handler, _ = self._make_handler(tmp_path)
        f = tmp_path / 'a' / 'b' / 'file.csv'
        assert handler._tm1_folder(str(f)) == 'MyFolder/a/b'

    def test_stop_cancels_pending_timers(self, tmp_path):
        handler, client = self._make_handler(tmp_path, debounce_wait=0.5)
        f = tmp_path / 'data.csv'
        f.write_text('x')
        handler._dispatch('created', str(f))
        handler.stop()
        import time; time.sleep(0.7)
        client.upload_file_from_path.assert_not_called()


class TestUploadDirectory:
    """Tests for upload_directory helper."""

    def _make_client(self):
        mock_client = MagicMock()
        mock_client.create_folder.return_value = True
        mock_client.upload_file_from_path.return_value = True
        return mock_client

    def test_flat_directory(self, tmp_path):
        """All files in a flat directory are uploaded to the target folder."""
        (tmp_path / "a.csv").write_text("a")
        (tmp_path / "b.csv").write_text("b")

        client = self._make_client()
        result = upload_directory(client, str(tmp_path), "MyFolder", "Files", False, False)

        assert result is True
        assert client.upload_file_from_path.call_count == 2
        for call in client.upload_file_from_path.call_args_list:
            assert call.kwargs["folder_name"] == "MyFolder"

    def test_nested_subdirectory(self, tmp_path):
        """Files in subdirectories are uploaded under mirrored TM1 subfolders."""
        sub = tmp_path / "sub"
        sub.mkdir()
        (tmp_path / "root.csv").write_text("root")
        (sub / "child.csv").write_text("child")

        client = self._make_client()
        result = upload_directory(client, str(tmp_path), "MyFolder", "Files", False, False)

        assert result is True
        assert client.upload_file_from_path.call_count == 2
        folder_names = {c.kwargs["folder_name"] for c in client.upload_file_from_path.call_args_list}
        assert "MyFolder" in folder_names
        assert "MyFolder/sub" in folder_names

    def test_empty_directory(self, tmp_path):
        """An empty directory succeeds with zero uploads."""
        client = self._make_client()
        result = upload_directory(client, str(tmp_path), "MyFolder", "Files", False, False)

        assert result is True
        client.upload_file_from_path.assert_not_called()

    def test_partial_failure_returns_false(self, tmp_path):
        """Returns False when at least one file fails to upload."""
        (tmp_path / "good.csv").write_text("ok")
        (tmp_path / "bad.csv").write_text("fail")

        client = self._make_client()
        client.upload_file_from_path.side_effect = [True, False]

        result = upload_directory(client, str(tmp_path), "MyFolder", "Files", False, False)

        assert result is False

    def test_compress_flag_passed_through(self, tmp_path):
        """compress flag is forwarded to each upload_file_from_path call."""
        (tmp_path / "data.csv").write_text("data")

        client = self._make_client()
        upload_directory(client, str(tmp_path), "MyFolder", "Files", compress=True, compress_transfer=False)

        call_kwargs = client.upload_file_from_path.call_args.kwargs
        assert call_kwargs["compress"] is True
        assert call_kwargs["compress_transfer"] is False

    def test_deeply_nested_structure(self, tmp_path):
        """Deeply nested directories produce correct TM1 folder paths."""
        deep = tmp_path / "a" / "b" / "c"
        deep.mkdir(parents=True)
        (deep / "file.csv").write_text("data")

        client = self._make_client()
        upload_directory(client, str(tmp_path), "Root", "Files", False, False)

        call_kwargs = client.upload_file_from_path.call_args.kwargs
        assert call_kwargs["folder_name"] == "Root/a/b/c"


class TestIntegration:
    """Integration tests."""

    def test_full_encryption_workflow(self, tmp_path):
        """Test complete encryption workflow."""
        config_file = tmp_path / "config.ini"
        key_file = tmp_path / "test.key"

        # Create config
        config = ConfigParser()
        config['PA_SAAS'] = {
            'api_key': 'secret_key_123',
            'tenant': 'my_tenant',
            'host': 'https://test.com',
            'database': 'tm1'
        }
        with open(config_file, 'w') as f:
            config.write(f)

        # Generate key
        ConfigEncryption.generate_key(str(key_file))

        # Encrypt config
        ConfigEncryption.encrypt_config(str(config_file), str(key_file))

        # Load encrypted config
        loaded_config = ConfigEncryption.load_config(str(config_file), str(key_file))

        # Verify values are correct
        assert loaded_config.get('PA_SAAS', 'api_key') == 'secret_key_123'
        assert loaded_config.get('PA_SAAS', 'tenant') == 'my_tenant'

    def test_compression_workflow(self, tmp_path):
        """Test compression and decompression workflow."""
        # Create test data
        original_content = b"Test data " * 1000

        # Compress
        compressed = FileCompression.compress(original_content)
        assert len(compressed) < len(original_content)

        # Verify it's compressed
        assert FileCompression.is_compressed(compressed)

        # Decompress
        decompressed = FileCompression.decompress(compressed)
        assert decompressed == original_content

        # Verify original is not compressed
        assert not FileCompression.is_compressed(original_content)


if __name__ == '__main__':
    pytest.main([__file__, '-v'])