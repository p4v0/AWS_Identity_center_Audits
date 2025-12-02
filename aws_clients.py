import logging
from datetime import datetime, timedelta
from typing import Dict, List, Tuple, Optional, Set
from botocore.exceptions import ClientError

logger = logging.getLogger(__name__)


def get_identity_center_instance(sso_admin_client) -> Tuple[Optional[str], Optional[str]]:
    try:
        response = sso_admin_client.list_instances()
        if response['Instances']:
            instance = response['Instances'][0]
            return instance['InstanceArn'], instance['IdentityStoreId']
        logger.error("No se encontro ninguna instancia de Identity Center")
        return None, None
    except ClientError as e:
        logger.error(f"Error obteniendo instancia de Identity Center: {e}")
        return None, None


def get_all_accounts(org_client) -> List[Dict]:
    accounts = []
    try:
        paginator = org_client.get_paginator('list_accounts')
        for page in paginator.paginate():
            accounts.extend(page['Accounts'])
        return accounts
    except ClientError as e:
        logger.error(f"Error obteniendo cuentas: {e}")
        return []


def get_account_details(org_client, account_ids: Set[str]) -> List[Dict]:
    accounts = []
    for account_id in account_ids:
        try:
            response = org_client.describe_account(AccountId=account_id)
            accounts.append(response['Account'])
        except ClientError as e:
            logger.warning(f"No se pudo obtener detalles de cuenta {account_id}: {e}")
            accounts.append({'Id': account_id, 'Name': f'Account-{account_id}', 'Status': 'UNKNOWN'})
    return accounts


def get_permission_sets(sso_admin_client, instance_arn: str) -> List[Dict]:
    permission_sets = []
    try:
        paginator = sso_admin_client.get_paginator('list_permission_sets')
        for page in paginator.paginate(InstanceArn=instance_arn):
            for ps_arn in page['PermissionSets']:
                try:
                    ps_details = sso_admin_client.describe_permission_set(
                        InstanceArn=instance_arn,
                        PermissionSetArn=ps_arn
                    )
                    permission_sets.append(ps_details['PermissionSet'])
                except ClientError as e:
                    logger.warning(f"Error obteniendo detalles de permission set {ps_arn}: {e}")
        return permission_sets
    except ClientError as e:
        logger.error(f"Error listando permission sets: {e}")
        return []


def get_permission_set_policies(sso_admin_client, instance_arn: str, ps_arn: str) -> Dict:
    policies = {
        'managed_policies': [],
        'inline_policy': None,
        'customer_managed_policies': []
    }
    
    try:
        paginator = sso_admin_client.get_paginator('list_managed_policies_in_permission_set')
        for page in paginator.paginate(InstanceArn=instance_arn, PermissionSetArn=ps_arn):
            policies['managed_policies'].extend(page['AttachedManagedPolicies'])
    except ClientError:
        pass
    
    try:
        inline = sso_admin_client.get_inline_policy_for_permission_set(
            InstanceArn=instance_arn,
            PermissionSetArn=ps_arn
        )
        if inline.get('InlinePolicy'):
            policies['inline_policy'] = inline['InlinePolicy']
    except ClientError:
        pass
    
    try:
        paginator = sso_admin_client.get_paginator('list_customer_managed_policy_references_in_permission_set')
        for page in paginator.paginate(InstanceArn=instance_arn, PermissionSetArn=ps_arn):
            policies['customer_managed_policies'].extend(page['CustomerManagedPolicyReferences'])
    except ClientError:
        pass
    
    return policies


def get_account_assignments(sso_admin_client, instance_arn: str, accounts: List[Dict], 
                           permission_sets: List[Dict]) -> List[Dict]:
    assignments = []
    total = len(accounts) * len(permission_sets)
    current = 0
    
    for account in accounts:
        account_id = account['Id']
        for ps in permission_sets:
            ps_arn = ps['PermissionSetArn']
            current += 1
            if current % 10 == 0:
                logger.info(f"Progreso asignaciones: {current}/{total} ({int(current*100/total)}%)")
            
            try:
                paginator = sso_admin_client.get_paginator('list_account_assignments')
                for page in paginator.paginate(
                    InstanceArn=instance_arn,
                    AccountId=account_id,
                    PermissionSetArn=ps_arn
                ):
                    for assignment in page['AccountAssignments']:
                        assignments.append({
                            'AccountId': account_id,
                            'AccountName': account['Name'],
                            'PermissionSetArn': ps_arn,
                            'PrincipalType': assignment['PrincipalType'],
                            'PrincipalId': assignment['PrincipalId']
                        })
            except ClientError as e:
                if 'AccessDenied' not in str(e):
                    logger.warning(f"Error en cuenta {account_id}: {e}")
    
    logger.info(f"Progreso asignaciones: {total}/{total} (100%)")
    return assignments


def get_identity_store_users(identity_store_client, identity_store_id: str) -> List[Dict]:
    users = []
    try:
        paginator = identity_store_client.get_paginator('list_users')
        for page in paginator.paginate(IdentityStoreId=identity_store_id):
            users.extend(page['Users'])
        return users
    except ClientError as e:
        logger.error(f"Error obteniendo usuarios: {e}")
        return []


def get_identity_store_groups(identity_store_client, identity_store_id: str) -> List[Dict]:
    groups = []
    try:
        paginator = identity_store_client.get_paginator('list_groups')
        for page in paginator.paginate(IdentityStoreId=identity_store_id):
            groups.extend(page['Groups'])
        return groups
    except ClientError as e:
        logger.error(f"Error obteniendo grupos: {e}")
        return []


def get_group_memberships(identity_store_client, identity_store_id: str, 
                         groups: List[Dict]) -> Dict[str, List[Dict]]:
    memberships = {}
    for group in groups:
        group_id = group['GroupId']
        members = []
        try:
            paginator = identity_store_client.get_paginator('list_group_memberships')
            for page in paginator.paginate(IdentityStoreId=identity_store_id, GroupId=group_id):
                members.extend(page['GroupMemberships'])
        except ClientError as e:
            logger.warning(f"Error obteniendo miembros del grupo {group_id}: {e}")
        memberships[group_id] = members
    return memberships


def query_cloudtrail_activity(athena_client, days: int, account_ids: Optional[Set[str]],
                              database: str, workgroup: str, output_location: str) -> Dict:
    end_date = datetime.now()
    start_date = end_date - timedelta(days=days)
    
    account_filter = ""
    if account_ids:
        accounts_list = "', '".join(account_ids)
        account_filter = f"AND recipientaccountid IN ('{accounts_list}')"
    
    query = f"""
    SELECT 
        useridentity.principalid,
        useridentity.arn,
        recipientaccountid,
        COUNT(*) as event_count,
        MIN(eventtime) as first_activity,
        MAX(eventtime) as last_activity,
        COUNT(DISTINCT eventname) as unique_actions
    FROM cloudtrail_logs
    WHERE year >= '{start_date.year}'
        AND year <= '{end_date.year}'
        AND eventtime >= '{start_date.strftime('%Y-%m-%d')}'
        AND eventtime <= '{end_date.strftime('%Y-%m-%d')}'
        AND useridentity.type = 'AssumedRole'
        AND useridentity.principalid LIKE '%AWSReservedSSO%'
        {account_filter}
    GROUP BY useridentity.principalid, useridentity.arn, recipientaccountid
    """
    
    try:
        response = athena_client.start_query_execution(
            QueryString=query,
            QueryExecutionContext={'Database': database},
            ResultConfiguration={'OutputLocation': output_location},
            WorkGroup=workgroup
        )
        
        query_execution_id = response['QueryExecutionId']
        logger.info(f"Query Athena iniciada: {query_execution_id}")
        
        import time
        max_wait = 300
        elapsed = 0
        while elapsed < max_wait:
            result = athena_client.get_query_execution(QueryExecutionId=query_execution_id)
            state = result['QueryExecution']['Status']['State']
            
            if state == 'SUCCEEDED':
                break
            elif state in ['FAILED', 'CANCELLED']:
                reason = result['QueryExecution']['Status'].get('StateChangeReason', 'Unknown')
                logger.error(f"Query Athena fallo: {reason}")
                return {}
            
            time.sleep(2)
            elapsed += 2
        
        if elapsed >= max_wait:
            logger.error("Timeout esperando resultado de Athena")
            return {}
        
        results = athena_client.get_query_results(QueryExecutionId=query_execution_id)
        
        activity = {}
        for row in results['ResultSet']['Rows'][1:]:
            principal_id = row['Data'][0].get('VarCharValue', '')
            arn = row['Data'][1].get('VarCharValue', '')
            account_id = row['Data'][2].get('VarCharValue', '')
            event_count = int(row['Data'][3].get('VarCharValue', 0))
            first_activity = row['Data'][4].get('VarCharValue', '')
            last_activity = row['Data'][5].get('VarCharValue', '')
            unique_actions = int(row['Data'][6].get('VarCharValue', 0))
            
            key = f"{principal_id}:{account_id}"
            activity[key] = {
                'arn': arn,
                'account_id': account_id,
                'event_count': event_count,
                'first_activity': first_activity,
                'last_activity': last_activity,
                'unique_actions': unique_actions
            }
        
        return activity
    except ClientError as e:
        logger.error(f"Error consultando CloudTrail: {e}")
        return {}
