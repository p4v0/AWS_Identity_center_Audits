import logging
from typing import Set
import boto3
from botocore.exceptions import ClientError, ProfileNotFound, NoCredentialsError

logger = logging.getLogger(__name__)


def validate_profile(profile_name: str) -> bool:
    try:
        session = boto3.Session(profile_name=profile_name)
        sts = session.client('sts')
        sts.get_caller_identity()
        return True
    except ProfileNotFound:
        logger.error(f"Perfil '{profile_name}' no encontrado")
        logger.info(f"Ejecuta: aws sso login --profile {profile_name}")
        return False
    except NoCredentialsError:
        logger.error(f"Perfil '{profile_name}' no tiene credenciales validas")
        logger.info(f"Ejecuta: aws sso login --profile {profile_name}")
        return False
    except ClientError as e:
        if 'ExpiredToken' in str(e):
            logger.error(f"Token expirado para perfil '{profile_name}'")
            logger.info(f"Ejecuta: aws sso login --profile {profile_name}")
        else:
            logger.error(f"Error validando perfil '{profile_name}': {e}")
        return False


def load_accounts_from_file(file_path: str) -> Set[str]:
    accounts = set()
    try:
        with open(file_path, 'r') as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith('#'):
                    account_id = line.split(':', 1)[0].strip() if ':' in line else line
                    if account_id:
                        accounts.add(account_id)
        return accounts
    except FileNotFoundError:
        logger.error(f"Archivo no encontrado: {file_path}")
        return set()
    except Exception as e:
        logger.error(f"Error leyendo archivo {file_path}: {e}")
        return set()


def parse_accounts_from_cli(accounts_str: str) -> Set[str]:
    accounts = set()
    for item in accounts_str.split(','):
        item = item.strip()
        account_id = item.split(':', 1)[0].strip() if ':' in item else item
        if account_id:
            accounts.add(account_id)
    return accounts
