# ACG PA SaaS File Uploader
This utility will upload files to Planning Analytics Software as a Service (PA SaaS) environments
## Usage:
    ACG_SaaS_Uploader upload <file_path> <folder_name> [--parent=<path>] [--key-file=<file>] [--config=<file>]
    ACG_SaaS_Uploader create-folder <folder_name> [--parent=<path>] [--key-file=<file>] [--config=<file>]
    ACG_SaaS_Uploader generate-key [--output=<file>]
    ACG_SaaS_Uploader encrypt-config [--key-file=<file>] [--config=<file>]
    ACG_SaaS_Uploader -h | --help
    ACG_SaaS_Uploader --version

## Arguments:
    <file_path>      Path to the file to upload
    <folder_name>    Name of the folder in TM1

## Options:
    -h --help              Show this screen
    --version              Show version
    --parent=<path>        Parent path in TM1 [default: Files]
    --key-file=<file>      Path to Fernet key file [default: .fernet.key]
    --output=<file>        Output file for generated key [default: .fernet.key]
    --config=<file>        Path to config file [default: config.ini]

## Commands:
    upload              Upload a file to TM1
    create-folder       Create a folder in TM1
    generate-key        Generate a new Fernet encryption key
    encrypt-config      Encrypt api_key and tenant in config.ini

## Examples:
    # Generate encryption key (do this first)
    ACG_SaaS_Uploader generate-key

    # Encrypt your config.ini credentials
    ACG_SaaS_Uploader encrypt-config

    # Upload file (will auto-decrypt credentials)
    ACG_SaaS_Uploader upload data.csv MyFolder

    # Create folder with custom key file
    ACG_SaaS_Uploader create-folder NewFolder --key-file=/secure/my.key

## Setup
    ### Update config.ini with your PA SaaS details:
    
    [PA_SaaS]
    base_url = https://your-pa-saas-url
    api_key = your_api_key
    tenant = your_tenant
    database = your_tm1_database)Name
    