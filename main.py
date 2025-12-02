#!/usr/bin/env python3

import boto3
import json
import argparse
import sys
import logging
from datetime import datetime

from utils import validate_profile, load_accounts_from_file, parse_accounts_from_cli
from aws_clients import (
    get_identity_center_instance,
    get_all_accounts,
    get_account_details,
    get_permission_sets,
    get_permission_set_policies,
    get_account_assignments,
    get_identity_store_users,
    get_identity_store_groups,
    get_group_memberships,
    query_cloudtrail_activity
)
from report import generate_audit_report, print_summary

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)
logger = logging.getLogger(__name__)


def main():
    parser = argparse.ArgumentParser(
        description='Auditoria de AWS Identity Center',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Ejemplos:
  # Toda la organizacion con perfiles SSO
  %(prog)s --profile-security PROFILE1 --profile-trail PROFILE2
  
  # Cuentas especificas desde archivo
  %(prog)s --accounts-file accounts.txt --profile-security PROFILE1 --profile-trail PROFILE2
  
  # Cuentas especificas desde CLI
  %(prog)s --accounts 111111111111,222222222222 --profile-security PROFILE1
  
  # En CloudShell (sin perfiles)
  %(prog)s --no-profile
  
  # Sin analisis de CloudTrail
  %(prog)s --profile-security PROFILE1 --skip-cloudtrail
        """
    )
    parser.add_argument('--region', default='us-east-2', help='Region de AWS')
    parser.add_argument('--days', type=int, default=60, help='Dias de actividad a analizar')
    parser.add_argument('--accounts-file', help='Archivo con IDs de cuentas (uno por linea)')
    parser.add_argument('--accounts', help='IDs de cuentas separados por comas')
    parser.add_argument('--profile-security', help='Perfil de la cuenta administradora')
    parser.add_argument('--profile-trail', help='Perfil con el trail organizacional')
    parser.add_argument('--no-profile', action='store_true', 
                       help='Ejecutar sin perfiles (CloudShell o credenciales por defecto)')
    parser.add_argument('--skip-cloudtrail', action='store_true',
                       help='Omitir analisis de CloudTrail')
    parser.add_argument('--athena-database', default='cloudtrail_db',
                       help='Base de datos Athena')
    parser.add_argument('--athena-workgroup', default='primary',
                       help='Workgroup de Athena')
    parser.add_argument('--athena-output',
                       help='Ubicacion de salida de Athena (ej: s3://aws-athena-query-results-ACCOUNT_ID-REGION/)')
    parser.add_argument('--output', default='reports/identity_center_audit.json', help='Archivo de salida')
    
    args = parser.parse_args()
    
    account_ids = set()
    if args.accounts_file:
        logger.info(f"Cargando cuentas desde archivo: {args.accounts_file}")
        account_ids.update(load_accounts_from_file(args.accounts_file))
    
    if args.accounts:
        logger.info(f"Cargando cuentas desde parametro CLI")
        account_ids.update(parse_accounts_from_cli(args.accounts))
    
    if account_ids:
        logger.info(f"Total de cuentas a auditar: {len(account_ids)}")
        logger.info(f"Cuentas: {', '.join(sorted(account_ids))}\n")
    else:
        logger.info("No se especificaron cuentas, se auditara toda la organizacion\n")
    
    if not args.no_profile:
        if not args.profile_security:
            logger.error("Debe especificar --profile-security o usar --no-profile")
            sys.exit(1)
        
        logger.info(f"Validando perfil de seguridad: {args.profile_security}")
        if not validate_profile(args.profile_security):
            sys.exit(1)
        
        if not args.skip_cloudtrail:
            if not args.profile_trail:
                logger.error("Debe especificar --profile-trail o usar --skip-cloudtrail")
                sys.exit(1)
            if not args.athena_output:
                logger.error("Debe especificar --athena-output cuando se usa CloudTrail")
                logger.info("Ejemplo: --athena-output s3://aws-athena-query-results-ACCOUNT_ID-REGION/")
                sys.exit(1)
            logger.info(f"Validando perfil de trail: {args.profile_trail}")
            if not validate_profile(args.profile_trail):
                sys.exit(1)
    
    logger.info(f"\nIniciando auditoria de Identity Center")
    logger.info(f"Region: {args.region}")
    logger.info(f"Periodo de analisis: {args.days} dias")
    logger.info(f"Fecha: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
    
    if args.no_profile:
        session_security = boto3.Session(region_name=args.region)
        session_trail = boto3.Session(region_name=args.region)
    else:
        session_security = boto3.Session(profile_name=args.profile_security, region_name=args.region)
        session_trail = boto3.Session(profile_name=args.profile_trail, region_name=args.region) if args.profile_trail else None
    
    sso_admin_client = session_security.client('sso-admin')
    identity_store_client = session_security.client('identitystore')
    org_client = session_security.client('organizations')
    
    logger.info("1. Obteniendo instancia de Identity Center...")
    instance_arn, identity_store_id = get_identity_center_instance(sso_admin_client)
    if not instance_arn:
        sys.exit(1)
    logger.info(f"   Instance ARN: {instance_arn}")
    logger.info(f"   Identity Store ID: {identity_store_id}\n")
    
    logger.info("2. Obteniendo cuentas...")
    if account_ids:
        accounts = get_account_details(org_client, account_ids)
        logger.info(f"   Cuentas especificadas: {len(accounts)}\n")
    else:
        accounts = get_all_accounts(org_client)
        logger.info(f"   Total de cuentas en la organizacion: {len(accounts)}\n")
    
    logger.info("3. Obteniendo usuarios...")
    users = get_identity_store_users(identity_store_client, identity_store_id)
    logger.info(f"   Total de usuarios: {len(users)}\n")
    
    logger.info("4. Obteniendo grupos...")
    groups = get_identity_store_groups(identity_store_client, identity_store_id)
    logger.info(f"   Total de grupos: {len(groups)}\n")
    
    logger.info("5. Obteniendo membresias de grupos...")
    memberships = get_group_memberships(identity_store_client, identity_store_id, groups)
    logger.info("")
    
    logger.info("6. Obteniendo permission sets...")
    permission_sets = get_permission_sets(sso_admin_client, instance_arn)
    logger.info(f"   Total de permission sets: {len(permission_sets)}\n")
    
    logger.info("7. Obteniendo politicas de permission sets...")
    ps_policies = {}
    for ps in permission_sets:
        ps_policies[ps['PermissionSetArn']] = get_permission_set_policies(
            sso_admin_client, instance_arn, ps['PermissionSetArn']
        )
    logger.info("")
    
    logger.info("8. Obteniendo asignaciones de cuentas...")
    assignments = get_account_assignments(sso_admin_client, instance_arn, accounts, permission_sets)
    logger.info(f"   Total de asignaciones: {len(assignments)}\n")
    
    activity = {}
    if not args.skip_cloudtrail and session_trail:
        logger.info(f"9. Consultando actividad en CloudTrail (ultimos {args.days} dias)...")
        athena_client = session_trail.client('athena')
        activity = query_cloudtrail_activity(
            athena_client, args.days, account_ids if account_ids else None,
            args.athena_database, args.athena_workgroup, args.athena_output
        )
        logger.info(f"   Registros de actividad encontrados: {len(activity)}\n")
    else:
        logger.info("9. Omitiendo analisis de CloudTrail\n")
    
    logger.info("10. Generando reporte de auditoria...")
    
    metadata = {
        'generated_at': datetime.now().isoformat(),
        'region': args.region,
        'analysis_period_days': args.days,
        'instance_arn': instance_arn,
        'identity_store_id': identity_store_id,
        'total_accounts': len(accounts),
        'cloudtrail_analyzed': not args.skip_cloudtrail,
        'scope': 'specific_accounts' if account_ids else 'full_organization',
        'target_accounts': list(account_ids) if account_ids else None
    }
    
    audit_report = generate_audit_report(
        users, groups, permission_sets, assignments, 
        memberships, ps_policies, activity, metadata
    )
    
    import os
    os.makedirs(os.path.dirname(args.output), exist_ok=True)
    
    with open(args.output, 'w', encoding='utf-8') as f:
        json.dump(audit_report, f, indent=2, ensure_ascii=False)
    
    logger.info(f"\nReporte guardado en: {args.output}")
    print_summary(audit_report, args.days)


if __name__ == '__main__':
    main()
