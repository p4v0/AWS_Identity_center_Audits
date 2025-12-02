import logging
from collections import defaultdict
from typing import Dict, List

logger = logging.getLogger(__name__)


def generate_audit_report(users: List[Dict], groups: List[Dict], permission_sets: List[Dict],
                         assignments: List[Dict], memberships: Dict, ps_policies: Dict,
                         activity: Dict, metadata: Dict) -> Dict:
    
    user_map = {u['UserId']: u for u in users}
    group_map = {g['GroupId']: g for g in groups}
    ps_map = {ps['PermissionSetArn']: ps for ps in permission_sets}
    
    user_assignments = defaultdict(list)
    group_assignments = defaultdict(list)
    
    for assignment in assignments:
        if assignment['PrincipalType'] == 'USER':
            user_assignments[assignment['PrincipalId']].append(assignment)
        elif assignment['PrincipalType'] == 'GROUP':
            group_assignments[assignment['PrincipalId']].append(assignment)
    
    audit_report = {
        'metadata': metadata,
        'summary': {
            'total_users': len(users),
            'total_groups': len(groups),
            'total_permission_sets': len(permission_sets),
            'total_accounts': metadata.get('total_accounts', 0),
            'total_assignments': len(assignments),
            'users_with_activity': 0,
            'users_without_activity': 0
        },
        'users': [],
        'groups': [],
        'permission_sets': [],
        'inactive_users': [],
        'excessive_permissions': []
    }
    
    for user in users:
        user_id = user['UserId']
        user_name = user.get('UserName', 'N/A')
        
        user_info = {
            'user_id': user_id,
            'user_name': user_name,
            'display_name': user.get('DisplayName', 'N/A'),
            'email': user.get('Emails', [{}])[0].get('Value', 'N/A') if user.get('Emails') else 'N/A',
            'direct_assignments': [],
            'group_memberships': [],
            'activity_by_account': {}
        }
        
        for assignment in user_assignments.get(user_id, []):
            ps = ps_map.get(assignment['PermissionSetArn'], {})
            user_info['direct_assignments'].append({
                'account_id': assignment['AccountId'],
                'account_name': assignment['AccountName'],
                'permission_set': ps.get('Name', 'Unknown'),
                'permission_set_arn': assignment['PermissionSetArn']
            })
        
        for group_id, members in memberships.items():
            if any(m['MemberId']['UserId'] == user_id for m in members):
                group = group_map.get(group_id, {})
                user_info['group_memberships'].append({
                    'group_id': group_id,
                    'group_name': group.get('DisplayName', 'Unknown')
                })
        
        has_activity = False
        for key, act in activity.items():
            principal_id = key.split(':')[0]
            if user_name in principal_id or user_name.replace('.', '_') in principal_id:
                account_id = act['account_id']
                user_info['activity_by_account'][account_id] = act
                has_activity = True
        
        audit_report['users'].append(user_info)
        
        if has_activity:
            audit_report['summary']['users_with_activity'] += 1
        
        if not has_activity and (user_info['direct_assignments'] or user_info['group_memberships']):
            audit_report['summary']['users_without_activity'] += 1
            audit_report['inactive_users'].append({
                'user_name': user_name,
                'user_id': user_id,
                'email': user_info['email'],
                'direct_assignments': len(user_info['direct_assignments']),
                'group_memberships': len(user_info['group_memberships'])
            })
    
    for group in groups:
        group_id = group['GroupId']
        group_name = group.get('DisplayName', 'N/A')
        
        group_info = {
            'group_id': group_id,
            'group_name': group_name,
            'description': group.get('Description', 'N/A'),
            'members': [],
            'assignments': []
        }
        
        for member in memberships.get(group_id, []):
            member_user_id = member['MemberId']['UserId']
            member_user = user_map.get(member_user_id, {})
            group_info['members'].append({
                'user_id': member_user_id,
                'user_name': member_user.get('UserName', 'Unknown')
            })
        
        for assignment in group_assignments.get(group_id, []):
            ps = ps_map.get(assignment['PermissionSetArn'], {})
            group_info['assignments'].append({
                'account_id': assignment['AccountId'],
                'account_name': assignment['AccountName'],
                'permission_set': ps.get('Name', 'Unknown'),
                'permission_set_arn': assignment['PermissionSetArn']
            })
        
        audit_report['groups'].append(group_info)
    
    for ps in permission_sets:
        ps_arn = ps['PermissionSetArn']
        policies = ps_policies.get(ps_arn, {})
        
        ps_info = {
            'name': ps.get('Name', 'Unknown'),
            'arn': ps_arn,
            'description': ps.get('Description', 'N/A'),
            'session_duration': ps.get('SessionDuration', 'N/A'),
            'managed_policies': [p['Name'] for p in policies.get('managed_policies', [])],
            'has_inline_policy': policies.get('inline_policy') is not None,
            'customer_managed_policies': policies.get('customer_managed_policies', []),
            'assignments_count': sum(1 for a in assignments if a['PermissionSetArn'] == ps_arn)
        }
        
        audit_report['permission_sets'].append(ps_info)
        
        admin_policies = ['AdministratorAccess', 'PowerUserAccess']
        if any(p in admin_policies for p in ps_info['managed_policies']):
            audit_report['excessive_permissions'].append({
                'permission_set': ps_info['name'],
                'reason': 'Contiene politicas administrativas',
                'policies': [p for p in ps_info['managed_policies'] if p in admin_policies],
                'assignments_count': ps_info['assignments_count']
            })
    
    return audit_report


def print_summary(audit_report: Dict, days: int):
    logger.info("\n=== RESUMEN DE AUDITORIA ===")
    logger.info(f"Total de cuentas: {audit_report['summary']['total_accounts']}")
    logger.info(f"Total de usuarios: {audit_report['summary']['total_users']}")
    logger.info(f"  - Con actividad: {audit_report['summary']['users_with_activity']}")
    logger.info(f"  - Sin actividad: {audit_report['summary']['users_without_activity']}")
    logger.info(f"Total de grupos: {audit_report['summary']['total_groups']}")
    logger.info(f"Total de permission sets: {audit_report['summary']['total_permission_sets']}")
    logger.info(f"Total de asignaciones: {audit_report['summary']['total_assignments']}")
    logger.info(f"\nUsuarios sin actividad (ultimos {days} dias): {len(audit_report['inactive_users'])}")
    logger.info(f"Permission sets con permisos excesivos: {len(audit_report['excessive_permissions'])}")
    
    if audit_report['inactive_users']:
        logger.info("\n=== USUARIOS SIN ACTIVIDAD (Top 10) ===")
        for user in audit_report['inactive_users'][:10]:
            logger.info(f"  - {user['user_name']} ({user['email']})")
            logger.info(f"    Asignaciones directas: {user['direct_assignments']}, Grupos: {user['group_memberships']}")
    
    if audit_report['excessive_permissions']:
        logger.info("\n=== PERMISOS EXCESIVOS ===")
        for perm in audit_report['excessive_permissions']:
            logger.info(f"  - {perm['permission_set']}: {perm['reason']}")
            logger.info(f"    Politicas: {', '.join(perm['policies'])}")
            logger.info(f"    Asignaciones: {perm['assignments_count']}")
