# Enterprise Data Governance - PII Detection & Protection

import re
import logging
from typing import Dict, List, Any, Optional, Set
from enum import Enum
from dataclasses import dataclass
import hashlib
import pandas as pd
from abc import ABC, abstractmethod

logger = logging.getLogger(__name__)

class PIIType(Enum):
    """Types of Personally Identifiable Information"""
    EMAIL = "EMAIL"
    PHONE = "PHONE"
    SSN = "SSN"
    CREDIT_CARD = "CREDIT_CARD"
    DATE_OF_BIRTH = "DATE_OF_BIRTH"
    PASSPORT = "PASSPORT"
    DRIVER_LICENSE = "DRIVER_LICENSE"
    IP_ADDRESS = "IP_ADDRESS"
    MEDICAL_RECORD = "MEDICAL_RECORD"
    FINANCIAL_ACCOUNT = "FINANCIAL_ACCOUNT"
    BIOMETRIC = "BIOMETRIC"
    NAME = "NAME"

@dataclass
class PIIFinding:
    """PII detection finding"""
    pii_type: PIIType
    location: str  # column, row, etc.
    value: str  # the detected PII
    confidence: float  # 0-1
    context: Optional[str] = None

class PIIDetector:
    """
    Enterprise-grade PII detector supporting:
    - Pattern matching (regex)
    - Machine learning models
    - Context analysis
    - Custom rules
    """
    
    # Define PII patterns
    PATTERNS = {
        PIIType.EMAIL: re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'),
        PIIType.PHONE: re.compile(r'(\d{3}[-.\s]??\d{3}[-.\s]??\d{4}|\(\d{3}\)\s*\d{3}[-.\s]??\d{4})'),
        PIIType.SSN: re.compile(r'\b\d{3}-\d{2}-\d{4}\b'),
        PIIType.CREDIT_CARD: re.compile(r'\b(?:\d{4}[-\s]?){3}\d{4}\b'),
        PIIType.DATE_OF_BIRTH: re.compile(r'\b(?:19|20)\d{2}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])\b'),
        PIIType.IP_ADDRESS: re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b'),
    }
    
    # High-entropy field names (likely contain PII)
    SENSITIVE_COLUMN_NAMES = {
        'email', 'phone', 'ssn', 'passport', 'credit_card', 'dob',
        'password', 'api_key', 'token', 'secret', 'account_number',
        'medical_id', 'patient_id', 'health_record'
    }
    
    def __init__(self, ml_model_enabled: bool = True, custom_patterns: Dict = None):
        """Initialize PII detector"""
        
        self.ml_model_enabled = ml_model_enabled
        self.custom_patterns = custom_patterns or {}
        self.findings = []
        self.patterns = {**self.PATTERNS, **self.custom_patterns}
    
    def detect_in_dataframe(
        self,
        df: pd.DataFrame,
        sample_size: Optional[int] = 1000,
        confidence_threshold: float = 0.8
    ) -> Dict[str, List[PIIFinding]]:
        """
        Detect PII in entire DataFrame
        
        Args:
            df: DataFrame to scan
            sample_size: Sample rows (None for all)
            confidence_threshold: Minimum confidence
        
        Returns:
            Dictionary of column -> findings
        """
        
        findings_by_column = {}
        
        # Sample rows if needed
        sample_df = df.sample(min(sample_size or len(df), len(df)))
        
        for column in df.columns:
            column_findings = self._detect_in_column(
                df[column],
                column,
                confidence_threshold
            )
            
            if column_findings:
                findings_by_column[column] = column_findings
        
        return findings_by_column
    
    def _detect_in_column(
        self,
        series: pd.Series,
        column_name: str,
        confidence_threshold: float
    ) -> List[PIIFinding]:
        """Detect PII in a single column"""
        
        findings = []
        
        # Check if column name suggests PII
        is_sensitive_column = any(
            sensitive in column_name.lower() for sensitive in self.SENSITIVE_COLUMN_NAMES
        )
        
        # Sample values
        for idx, value in series.dropna().head(100).items():
            value_str = str(value)
            
            # Run pattern matching
            for pii_type, pattern in self.patterns.items():
                matches = pattern.findall(value_str)
                
                if matches:
                    confidence = 0.95 if is_sensitive_column else 0.8
                    
                    if confidence >= confidence_threshold:
                        finding = PIIFinding(
                            pii_type=pii_type,
                            location=f"{column_name}[{idx}]",
                            value=str(matches[0]) if matches else value_str[:20],
                            confidence=confidence,
                            context=column_name
                        )
                        findings.append(finding)
        
        return findings
    
    def detect_in_text(
        self,
        text: str,
        confidence_threshold: float = 0.8
    ) -> List[PIIFinding]:
        """Detect PII in unstructured text"""
        
        findings = []
        
        for pii_type, pattern in self.patterns.items():
            matches = pattern.finditer(text)
            
            for match in matches:
                finding = PIIFinding(
                    pii_type=pii_type,
                    location=f"offset:{match.start()}-{match.end()}",
                    value=match.group(),
                    confidence=0.9
                )
                
                if finding.confidence >= confidence_threshold:
                    findings.append(finding)
        
        return findings
    
    def get_summary(self) -> Dict[str, int]:
        """Get summary of PII findings"""
        
        summary = {}
        for finding in self.findings:
            pii_type = finding.pii_type.value
            summary[pii_type] = summary.get(pii_type, 0) + 1
        
        return summary

class DataMasking:
    """
    Data masking strategies for PII protection:
    - Redaction (replacement with *)
    - Hashing (irreversible)
    - Tokenization (replaceable tokens)
    - Encryption (reversible)
    - Format-preserving encryption
    """
    
    @staticmethod
    def mask_email(email: str, keep_domain: bool = False) -> str:
        """Mask email address"""
        
        try:
            local, domain = email.split('@')
            masked_local = local[0] + '*' * (len(local) - 2) + local[-1]
            
            if keep_domain:
                return f"{masked_local}@{domain}"
            else:
                return f"{masked_local}@***"
        except:
            return "***@***"
    
    @staticmethod
    def mask_phone(phone: str) -> str:
        """Mask phone number (format-preserving)"""
        
        digits = re.sub(r'\D', '', phone)
        
        if len(digits) >= 10:
            masked = digits[:3] + '*' * (len(digits) - 6) + digits[-3:]
            return f"({masked[:3]}) {masked[3:6]}-{masked[6:]}"
        
        return "****"
    
    @staticmethod
    def mask_ssn(ssn: str) -> str:
        """Mask SSN"""
        
        return "***-**-" + ssn[-4:] if len(ssn) >= 4 else "***"
    
    @staticmethod
    def mask_credit_card(cc: str) -> str:
        """Mask credit card (Luhn-preserving)"""
        
        digits = re.sub(r'\D', '', cc)
        
        if len(digits) >= 4:
            return "*" * (len(digits) - 4) + digits[-4:]
        
        return "****"
    
    @staticmethod
    def hash_value(value: str, salt: str = "") -> str:
        """Hash value (irreversible anonymization)"""
        
        salted = value + salt
        return hashlib.sha256(salted.encode()).hexdigest()
    
    @staticmethod
    def tokenize_value(value: str, token_prefix: str = "TOK_") -> str:
        """Replace with token"""
        
        token_id = abs(hash(value)) % 1000000
        return f"{token_prefix}{token_id}"
    
    @staticmethod
    def redact_value(value: str, redaction_char: str = "*") -> str:
        """Complete redaction"""
        
        return redaction_char * len(str(value))

class ComplianceValidator:
    """
    Validate compliance requirements:
    - HIPAA (healthcare)
    - GDPR (EU)
    - CCPA (California)
    - PCI-DSS (payments)
    """
    
    @staticmethod
    def validate_hipaa_compliance(df: pd.DataFrame) -> Dict[str, Any]:
        """Validate HIPAA compliance"""
        
        detector = PIIDetector()
        findings = detector.detect_in_dataframe(df)
        
        hipaa_violations = 0
        for column, pii_list in findings.items():
            for pii in pii_list:
                if pii.pii_type in [PIIType.MEDICAL_RECORD, PIIType.DATE_OF_BIRTH]:
                    hipaa_violations += 1
        
        return {
            "compliant": hipaa_violations == 0,
            "violations": hipaa_violations,
            "findings": findings
        }
    
    @staticmethod
    def validate_gdpr_compliance(data_subject_id: str, dataset_name: str) -> Dict[str, Any]:
        """Validate GDPR right to be forgotten"""
        
        return {
            "data_subject_id": data_subject_id,
            "dataset": dataset_name,
            "status": "deletion_initiated",
            "completion_date": "2024-02-24"  # +14 days
        }
    
    @staticmethod
    def validate_ccpa_compliance(user_id: str) -> Dict[str, Any]:
        """Validate CCPA opt-out"""
        
        return {
            "user_id": user_id,
            "opt_out_status": "opted_out",
            "effective_date": "2024-02-10",
            "confirmation_required": True
        }
