# RBAC (Role-Based Access Control) Engine

import logging
from typing import Dict, List, Set, Optional, Any
from enum import Enum
from dataclasses import dataclass, field
from datetime import datetime, timedelta
import json

logger = logging.getLogger(__name__)

class Permission(Enum):
    """Granular permissions"""
    READ = "read"
    WRITE = "write"
    DELETE = "delete"
    EXECUTE = "execute"
    ADMIN = "admin"

@dataclass
class Role:
    """Role definition"""
    name: str
    description: str
    permissions: Set[Permission] = field(default_factory=set)
    resources: Set[str] = field(default_factory=set)

@dataclass
class AccessPolicy:
    """Access control policy"""
    policy_id: str
    subject: str  # user or role
    resource: str  # dataset, table, column
    action: Permission
    effect: str  # ALLOW or DENY
    conditions: Dict[str, Any] = field(default_factory=dict)
    valid_from: Optional[datetime] = None
    valid_until: Optional[datetime] = None

class RBACEngine:
    """
    Enterprise RBAC implementation:
    - Role definitions
    - Permission management
    - Dynamic policy evaluation
    - Temporal access control
    """
    
    def __init__(self):
        """Initialize RBAC engine"""
        
        self.roles: Dict[str, Role] = {}
        self.user_roles: Dict[str, Set[str]] = {}
        self.policies: List[AccessPolicy] = []
        self._initialize_default_roles()
    
    def _initialize_default_roles(self):
        """Initialize standard roles"""
        
        # Data Engineer role
        data_engineer = Role(
            name="data_engineer",
            description="Data engineering and pipeline development",
            permissions={Permission.READ, Permission.WRITE, Permission.EXECUTE},
            resources={"staging_*", "raw_*"}
        )
        self.roles["data_engineer"] = data_engineer
        
        # Data Analyst role
        data_analyst = Role(
            name="data_analyst",
            description="Analytics and reporting",
            permissions={Permission.READ, Permission.EXECUTE},
            resources={"analytics_*", "marts_*"}
        )
        self.roles["data_analyst"] = data_analyst
        
        # Data Steward role
        data_steward = Role(
            name="data_steward",
            description="Data governance and quality",
            permissions={Permission.READ, Permission.WRITE, Permission.ADMIN},
            resources={"*"}
        )
        self.roles["data_steward"] = data_steward
        
        # Admin role
        admin = Role(
            name="admin",
            description="System administrator",
            permissions={Permission.READ, Permission.WRITE, Permission.DELETE, 
                        Permission.EXECUTE, Permission.ADMIN},
            resources={"*"}
        )
        self.roles["admin"] = admin
    
    def create_role(
        self,
        role_name: str,
        description: str,
        permissions: Set[Permission],
        resources: Set[str]
    ):
        """Create custom role"""
        
        role = Role(
            name=role_name,
            description=description,
            permissions=permissions,
            resources=resources
        )
        
        self.roles[role_name] = role
        logger.info(f"Created role: {role_name}")
    
    def assign_role_to_user(self, user_id: str, role_name: str):
        """Assign role to user"""
        
        if role_name not in self.roles:
            raise ValueError(f"Role {role_name} not found")
        
        if user_id not in self.user_roles:
            self.user_roles[user_id] = set()
        
        self.user_roles[user_id].add(role_name)
        logger.info(f"Assigned role {role_name} to user {user_id}")
    
    def create_access_policy(
        self,
        policy_id: str,
        subject: str,
        resource: str,
        action: Permission,
        effect: str = "ALLOW",
        conditions: Optional[Dict] = None,
        valid_until: Optional[datetime] = None
    ):
        """Create fine-grained access policy"""
        
        policy = AccessPolicy(
            policy_id=policy_id,
            subject=subject,
            resource=resource,
            action=action,
            effect=effect,
            conditions=conditions or {},
            valid_from=datetime.now(),
            valid_until=valid_until
        )
        
        self.policies.append(policy)
        logger.info(f"Created policy: {policy_id}")
    
    def evaluate_access(
        self,
        user_id: str,
        resource: str,
        action: Permission,
        context: Optional[Dict] = None
    ) -> bool:
        """
        Evaluate if user can access resource
        
        Args:
            user_id: User identifier
            resource: Resource (database.table.column)
            action: Action to perform
            context: Additional context (time, department, etc.)
        
        Returns:
            True if access allowed, False otherwise
        """
        
        context = context or {}
        
        # Check explicit policies (DENY takes precedence)
        for policy in self.policies:
            if self._policy_matches(policy, user_id, resource, action, context):
                if policy.effect == "DENY":
                    logger.warning(f"Access denied for {user_id} to {resource} ({action})")
                    return False
        
        # Check role-based permissions
        user_role_names = self.user_roles.get(user_id, set())
        
        for role_name in user_role_names:
            role = self.roles.get(role_name)
            
            if role and self._role_grants_access(role, resource, action):
                logger.info(f"Access granted for {user_id} to {resource} ({action})")
                return True
        
        logger.warning(f"Access denied for {user_id} to {resource} ({action})")
        return False
    
    def _policy_matches(
        self,
        policy: AccessPolicy,
        user_id: str,
        resource: str,
        action: Permission,
        context: Dict
    ) -> bool:
        """Check if policy matches request"""
        
        # Check subject (user or role)
        subject_matches = (policy.subject == user_id or 
                          policy.subject in self.user_roles.get(user_id, set()))
        
        # Check resource (supports wildcards)
        resource_matches = self._resource_matches(policy.resource, resource)
        
        # Check action
        action_matches = policy.action == action
        
        # Check temporal validity
        now = datetime.now()
        temporal_valid = (
            (policy.valid_from is None or policy.valid_from <= now) and
            (policy.valid_until is None or policy.valid_until >= now)
        )
        
        # Check conditions
        conditions_met = all(
            self._evaluate_condition(cond_key, cond_value, context)
            for cond_key, cond_value in policy.conditions.items()
        )
        
        return (subject_matches and resource_matches and 
                action_matches and temporal_valid and conditions_met)
    
    def _role_grants_access(
        self,
        role: Role,
        resource: str,
        action: Permission
    ) -> bool:
        """Check if role grants access"""
        
        # Check permission
        if action not in role.permissions:
            return False
        
        # Check resource (supports wildcards)
        for role_resource in role.resources:
            if self._resource_matches(role_resource, resource):
                return True
        
        return False
    
    def _resource_matches(self, pattern: str, resource: str) -> bool:
        """Match resource with wildcard support"""
        
        import fnmatch
        return fnmatch.fnmatch(resource, pattern)
    
    def _evaluate_condition(self, key: str, value: Any, context: Dict) -> bool:
        """Evaluate conditional expression"""
        
        context_value = context.get(key)
        
        if isinstance(value, dict):
            # Complex condition
            if "$eq" in value:
                return context_value == value["$eq"]
            elif "$ne" in value:
                return context_value != value["$ne"]
            elif "$in" in value:
                return context_value in value["$in"]
            elif "$nin" in value:
                return context_value not in value["$nin"]
        
        return context_value == value
    
    def get_user_permissions(self, user_id: str) -> Dict[str, List[str]]:
        """Get all permissions for user"""
        
        permissions = {}
        
        for role_name in self.user_roles.get(user_id, set()):
            role = self.roles.get(role_name)
            
            if role:
                for resource in role.resources:
                    if resource not in permissions:
                        permissions[resource] = []
                    
                    permissions[resource].extend([p.value for p in role.permissions])
        
        return permissions

class AuditLogger:
    """Log all access for compliance"""
    
    def __init__(self):
        """Initialize audit logger"""
        self.audit_log = []
    
    def log_access(
        self,
        user_id: str,
        resource: str,
        action: str,
        allowed: bool,
        timestamp: Optional[datetime] = None
    ):
        """Log data access"""
        
        log_entry = {
            "timestamp": timestamp or datetime.now().isoformat(),
            "user_id": user_id,
            "resource": resource,
            "action": action,
            "allowed": allowed
        }
        
        self.audit_log.append(log_entry)
        
        status = "ALLOWED" if allowed else "DENIED"
        logger.info(f"[AUDIT] {user_id} -> {resource} ({action}) [{status}]")
    
    def get_audit_trail(self, user_id: str, days: int = 30) -> List[Dict]:
        """Get audit trail for user"""
        
        cutoff_date = datetime.now() - timedelta(days=days)
        
        return [
            entry for entry in self.audit_log
            if entry['user_id'] == user_id and
            datetime.fromisoformat(entry['timestamp']) > cutoff_date
        ]
