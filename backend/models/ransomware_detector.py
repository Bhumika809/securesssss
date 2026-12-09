import os
import hashlib
import math
import tempfile
import numpy as np
import pandas as pd
from typing import Dict, List, Tuple, Any, Optional
import pefile
import zipfile
import struct
from collections import Counter
import pickle
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
import logging

try:
    import magic
except ImportError:
    magic = None
    print("Warning: python-magic not available. File type detection will be limited.")

try:
    import rarfile
except ImportError:
    rarfile = None
    print("Warning: rarfile not available. RAR file analysis will be skipped.")

# Setup logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class RansomwareDetector:
    """
    Advanced ransomware detection model using multiple analysis techniques:
    - File entropy analysis
    - PE header analysis
    - File signature detection
    - String analysis
    - Behavioral pattern matching
    - Safe ZIP archive content scanning (zip slip, zip bombs, per-file scan)
    """
    
    # ---- ZIP archive scanning limits ----
    ZIP_MAX_MEMBERS = 1000                       # too many entries -> likely malicious
    ZIP_MAX_MEMBER_SIZE = 100 * 1024 * 1024      # 100MB max uncompressed per member
    ZIP_MAX_TOTAL_SIZE = 500 * 1024 * 1024       # 500MB max total uncompressed
    ZIP_MAX_COMPRESSION_RATIO = 100              # uncompressed/compressed ratio (zip bomb)
    ZIP_MIN_SIZE_FOR_RATIO_CHECK = 1 * 1024 * 1024  # only apply ratio check above 1MB
    ZIP_MAX_DEPTH = 2                            # nested archive recursion limit
    
    # Ordered threat levels used to pick the worst result
    THREAT_ORDER = {
        'CLEAN': 0, 'LOW': 1, 'MEDIUM': 2, 'HIGH': 3, 'CRITICAL': 4, 'UNKNOWN': 0
    }
    
    def __init__(self):
        self.known_ransomware_signatures = {
            # Test virus signatures
            'eicar': [b'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*', b'EICAR'],
            # Common ransomware file signatures and strings
            'wannacry': [b'@WanaDecryptor@', b'Wanna Decrypt0r', b'.WNCRY'],
            'petya': [b'Your files are encrypted', b'1Mz7153HMuxXTuR2R1t78mGSdzaAtNbBWX'],
            'cryptolocker': [b'CryptoLocker', b'Your files are encrypted'],
            'locky': [b'_Locky_recover_instructions.txt', b'.locky'],
            'ryuk': [b'RyukReadMe.txt', b'ryuk', b'HERMES'],
            'maze': [b'maze-decrypt.txt', b'DECRYPT-FILES.html'],
            'sodinokibi': [b'recover+', b'sodinokibi'],
            'generic_ransom': [
                b'Your files have been encrypted',
                b'pay the ransom',
                b'bitcoin',
                b'decrypt',
                b'ransomware',
                b'recovery key',
                b'private key',
                b'contact us for decryption'
            ]
        }
        
        # Suspicious file extensions commonly used by ransomware
        self.suspicious_extensions = {
            '.encrypted', '.locked', '.crypto', '.crypt', '.enc', '.vault',
            '.dharma', '.cerber', '.locky', '.zepto', '.wncry', '.wcry',
            '.sage', '.spora', '.thor', '.aaa', '.abc', '.xyz', '.zzz',
            '.micro', '.mp3', '.corona', '.VirLock', '.R5A', '.R4A',
            '.herbst', '.nuclear', '.xdata', '.why', '.btc', '.wallet'
        }
        
        # Initialize the ML model (would be trained on actual dataset)
        self.ml_model = RandomForestClassifier(n_estimators=100, random_state=42)
        self.vectorizer = TfidfVectorizer(max_features=1000)
        
        # Load pre-trained model if available
        self._load_trained_model()
    
    def _load_trained_model(self):
        """Load pre-trained model if available"""
        try:
            model_path = os.path.join(os.path.dirname(__file__), 'trained_model.pkl')
            if os.path.exists(model_path):
                with open(model_path, 'rb') as f:
                    self.ml_model = pickle.load(f)
                logger.info("Loaded pre-trained model")
        except Exception as e:
            logger.warning(f"Could not load pre-trained model: {e}")
    
    def calculate_entropy(self, data: bytes) -> float:
        """Calculate Shannon entropy of file data"""
        if not data:
            return 0
        
        # Count frequency of each byte
        byte_counts = Counter(data)
        data_len = len(data)
        
        # Calculate entropy
        entropy = 0
        for count in byte_counts.values():
            probability = count / data_len
            if probability > 0:
                entropy -= probability * math.log2(probability)
        
        return entropy
    
    def extract_pe_features(self, file_path: str) -> Dict[str, Any]:
        """Extract features from PE files"""
        features = {}
        try:
            pe = pefile.PE(file_path)
            
            # Basic PE information
            features['num_sections'] = len(pe.sections)
            features['num_imports'] = len(pe.DIRECTORY_ENTRY_IMPORT) if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT') else 0
            features['entry_point'] = pe.OPTIONAL_HEADER.AddressOfEntryPoint
            features['image_base'] = pe.OPTIONAL_HEADER.ImageBase
            
            # Section analysis
            section_entropies = []
            executable_sections = 0
            writable_sections = 0
            
            for section in pe.sections:
                section_entropy = self.calculate_entropy(section.get_data())
                section_entropies.append(section_entropy)
                
                # Check section characteristics
                if section.Characteristics & 0x20000000:  # IMAGE_SCN_MEM_EXECUTE
                    executable_sections += 1
                if section.Characteristics & 0x80000000:  # IMAGE_SCN_MEM_WRITE
                    writable_sections += 1
            
            features['avg_section_entropy'] = np.mean(section_entropies) if section_entropies else 0
            features['max_section_entropy'] = max(section_entropies) if section_entropies else 0
            features['executable_sections'] = executable_sections
            features['writable_sections'] = writable_sections
            
            # Import analysis
            suspicious_imports = [
                'CreateFile', 'WriteFile', 'CryptEncrypt', 'CryptGenKey',
                'FindFirstFile', 'FindNextFile', 'SetFileAttributes',
                'DeleteFile', 'ShellExecute', 'WinExec', 'CreateProcess'
            ]
            
            suspicious_import_count = 0
            if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    for imp in entry.imports:
                        if imp.name and imp.name.decode('utf-8', errors='ignore') in suspicious_imports:
                            suspicious_import_count += 1
            
            features['suspicious_imports'] = suspicious_import_count
            
        except Exception as e:
            logger.error(f"Error extracting PE features: {e}")
            features = {
                'num_sections': 0, 'num_imports': 0, 'entry_point': 0,
                'image_base': 0, 'avg_section_entropy': 0, 'max_section_entropy': 0,
                'executable_sections': 0, 'writable_sections': 0, 'suspicious_imports': 0
            }
        
        return features
    
    def analyze_file_content(self, file_path: str) -> Dict[str, Any]:
        """Analyze file content for suspicious patterns"""
        features = {}
        
        try:
            with open(file_path, 'rb') as f:
                content = f.read()
            
            # Basic file analysis
            features['file_size'] = len(content)
            features['entropy'] = self.calculate_entropy(content)
            
            # Check for known ransomware signatures
            signature_matches = 0
            matched_families = []
            
            for family, signatures in self.known_ransomware_signatures.items():
                for signature in signatures:
                    if signature in content:
                        signature_matches += 1
                        matched_families.append(family)
            
            features['signature_matches'] = signature_matches
            features['matched_families'] = list(set(matched_families))
            
            # String analysis
            strings = self._extract_strings(content)
            features['num_strings'] = len(strings)
            
            # Check for suspicious strings
            suspicious_keywords = [
                'encrypt', 'decrypt', 'ransom', 'bitcoin', 'payment',
                'recover', 'restore', 'key', 'unlock', 'virus',
                'trojan', 'malware', 'hack', 'attack'
            ]
            
            suspicious_string_count = 0
            for string in strings:
                for keyword in suspicious_keywords:
                    if keyword.lower() in string.lower():
                        suspicious_string_count += 1
                        break
            
            features['suspicious_strings'] = suspicious_string_count
            
            # URL/Email analysis
            urls = self._extract_urls(strings)
            emails = self._extract_emails(strings)
            features['num_urls'] = len(urls)
            features['num_emails'] = len(emails)
            
        except Exception as e:
            logger.error(f"Error analyzing file content: {e}")
            features = {
                'file_size': 0, 'entropy': 0, 'signature_matches': 0,
                'matched_families': [], 'num_strings': 0, 'suspicious_strings': 0,
                'num_urls': 0, 'num_emails': 0
            }
        
        return features
    
    def _extract_strings(self, content: bytes, min_length: int = 4) -> List[str]:
        """Extract printable strings from binary content"""
        strings = []
        current_string = ""
        
        for byte in content:
            if 32 <= byte <= 126:  # Printable ASCII
                current_string += chr(byte)
            else:
                if len(current_string) >= min_length:
                    strings.append(current_string)
                current_string = ""
        
        if len(current_string) >= min_length:
            strings.append(current_string)
        
        return strings
    
    def _extract_urls(self, strings: List[str]) -> List[str]:
        """Extract URLs from strings"""
        import re
        url_pattern = re.compile(r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+')
        urls = []
        for string in strings:
            urls.extend(url_pattern.findall(string))
        return urls
    
    def _extract_emails(self, strings: List[str]) -> List[str]:
        """Extract email addresses from strings"""
        import re
        email_pattern = re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b')
        emails = []
        for string in strings:
            emails.extend(email_pattern.findall(string))
        return emails
    
    def check_file_extension(self, file_path: str) -> bool:
        """Check if file has suspicious extension"""
        _, ext = os.path.splitext(file_path.lower())
        return ext in self.suspicious_extensions
    
    # ------------------------------------------------------------------
    # ZIP archive scanning
    # ------------------------------------------------------------------
    def is_zip_file(self, file_path: str) -> bool:
        """Detect a ZIP by magic bytes first, extension as fallback"""
        try:
            with open(file_path, 'rb') as f:
                if f.read(4) in (b'PK\x03\x04', b'PK\x05\x06', b'PK\x07\x08'):
                    return True
        except OSError:
            return False
        return file_path.lower().endswith('.zip')
    
    def get_unsafe_zip_reason(self, member_name: str) -> Optional[str]:
        """Return a reason string if the archive entry path is unsafe, else None"""
        if not member_name:
            return "Empty archive entry name"
        
        # Normalize separators, then look for traversal / absolute paths
        normalized = member_name.replace('\\', '/')
        
        if normalized.startswith('/') or normalized.startswith('//'):
            return "Absolute path in archive entry"
        
        # Drive letters like C:/... or C:...
        if len(normalized) >= 2 and normalized[1] == ':':
            return "Drive letter path in archive entry"
        
        parts = normalized.split('/')
        if any(part == '..' for part in parts):
            return "Path traversal ('..') in archive entry"
        
        if normalized.startswith('~'):
            return "Home-relative path in archive entry"
        
        return None
    
    def check_zip_bomb(self, zf: zipfile.ZipFile) -> List[str]:
        """Inspect archive metadata for zip bomb characteristics (no extraction)"""
        issues = []
        infos = zf.infolist()
        
        if len(infos) > self.ZIP_MAX_MEMBERS:
            issues.append(
                f"Archive has too many entries ({len(infos)} > {self.ZIP_MAX_MEMBERS})"
            )
        
        total_uncompressed = 0
        for info in infos:
            total_uncompressed += info.file_size
            
            if info.file_size > self.ZIP_MAX_MEMBER_SIZE:
                issues.append(
                    f"Entry '{info.filename}' declares an extremely large "
                    f"uncompressed size ({info.file_size} bytes)"
                )
            
            # High compression ratio on a reasonably sized payload = classic zip bomb
            if (info.file_size > self.ZIP_MIN_SIZE_FOR_RATIO_CHECK
                    and info.compress_size > 0):
                ratio = info.file_size / info.compress_size
                if ratio > self.ZIP_MAX_COMPRESSION_RATIO:
                    issues.append(
                        f"Entry '{info.filename}' has a suspicious compression ratio "
                        f"({ratio:.0f}:1) - possible zip bomb"
                    )
        
        if total_uncompressed > self.ZIP_MAX_TOTAL_SIZE:
            issues.append(
                f"Total uncompressed size ({total_uncompressed} bytes) exceeds "
                f"the safety limit ({self.ZIP_MAX_TOTAL_SIZE} bytes) - possible zip bomb"
            )
        
        return issues
    
    def _extract_zip_member(self, zf: zipfile.ZipFile, info: zipfile.ZipInfo,
                            dest_dir: str, index: int = 0) -> Optional[str]:
        """Stream one archive entry to disk with a hard size cap.
        
        Never trusts the declared uncompressed size: extraction aborts as soon
        as the actual bytes written exceed the limit.
        """
        # Flatten the name: keep only the basename to guarantee the file
        # lands inside dest_dir (defense in depth against zip slip)
        safe_name = os.path.basename(info.filename.replace('\\', '/').rstrip('/'))
        if not safe_name:
            safe_name = f"entry_{index}"
        
        # Prefix with the entry index so duplicate basenames never collide
        dest_path = os.path.join(dest_dir, f"{index:04d}_{safe_name}")
        written = 0
        
        try:
            with zf.open(info, 'r') as source, open(dest_path, 'wb') as target:
                while True:
                    chunk = source.read(1024 * 1024)  # 1MB chunks
                    if not chunk:
                        break
                    written += len(chunk)
                    if written > self.ZIP_MAX_MEMBER_SIZE:
                        raise ValueError(
                            f"Entry '{info.filename}' exceeded the extraction size limit"
                        )
                    target.write(chunk)
            return dest_path
        except Exception as e:
            logger.warning(f"Failed to extract '{info.filename}': {e}")
            try:
                if os.path.exists(dest_path):
                    os.remove(dest_path)
            except OSError:
                pass
            return None
    
    def scan_zip_contents(self, file_path: str, depth: int = 0) -> Dict[str, Any]:
        """Safely scan every file inside a ZIP archive.
        
        - Opens the archive read-only (nothing is executed)
        - Rejects unsafe entry paths (../../file.exe, absolute paths, ...)
        - Rejects zip bombs based on declared sizes and compression ratios
        - Extracts each entry to a temp folder and runs the normal detector
        - Returns the worst result found across all entries
        """
        zip_scan = {
            'is_zip': True,
            'entries': [],
            'scanned_entries': 0,
            'unsafe_paths': [],
            'zip_bomb_issues': [],
            'entry_results': [],
            'worst_threat_level': 'CLEAN',
            'worst_entry': None,
            'matched_families': [],
            'error': None,
        }
        
        try:
            # Open WITHOUT extracting anything first (metadata-only inspection)
            with zipfile.ZipFile(file_path, 'r') as zf:
                infos = zf.infolist()
                zip_scan['entries'] = [i.filename for i in infos]
                
                # 1) Unsafe path check (zip slip / path traversal)
                for info in infos:
                    reason = self.get_unsafe_zip_reason(info.filename)
                    if reason:
                        zip_scan['unsafe_paths'].append({
                            'entry': info.filename,
                            'reason': reason,
                        })
                
                # 2) Zip bomb check (metadata only, no extraction)
                zip_scan['zip_bomb_issues'] = self.check_zip_bomb(zf)
                
                # 3) Integrity check + extract and scan each safe entry.
                #    testzip() decompresses every member, so it is only run
                #    once the zip bomb checks have passed.
                unsafe_names = {u['entry'] for u in zip_scan['unsafe_paths']}
                
                if not zip_scan['zip_bomb_issues']:
                    bad_member = zf.testzip()
                    if bad_member:
                        zip_scan['error'] = f"Corrupt archive entry: {bad_member}"
                    
                    with tempfile.TemporaryDirectory(prefix='zip_scan_') as tmp_dir:
                        for index, info in enumerate(infos):
                            if info.is_dir() or info.filename in unsafe_names:
                                continue
                            
                            extracted = self._extract_zip_member(zf, info, tmp_dir, index)
                            if not extracted:
                                continue
                            
                            # Recursively scan nested archives (bounded depth)
                            entry_result = self.analyze_file(
                                extracted, archive_depth=depth + 1
                            )
                            entry_result['archive_entry'] = info.filename
                            zip_scan['entry_results'].append(entry_result)
                            zip_scan['scanned_entries'] += 1
                else:
                    logger.warning(
                        f"Skipping extraction of {file_path}: zip bomb indicators found"
                    )
        except zipfile.BadZipFile as e:
            zip_scan['error'] = f"Invalid ZIP archive: {e}"
        except Exception as e:
            logger.error(f"Error scanning ZIP contents of {file_path}: {e}")
            zip_scan['error'] = str(e)
        
        # 4) Aggregate: the worst result across all entries wins
        worst_level = 'CLEAN'
        families = []
        
        for entry_result in zip_scan['entry_results']:
            level = entry_result.get('threat_level', 'CLEAN')
            if self.THREAT_ORDER.get(level, 0) > self.THREAT_ORDER.get(worst_level, 0):
                worst_level = level
                zip_scan['worst_entry'] = entry_result.get('archive_entry')
            families.extend(entry_result.get('matched_families', []))
        
        # Structural attacks are dangerous on their own
        if zip_scan['unsafe_paths']:
            if self.THREAT_ORDER['HIGH'] > self.THREAT_ORDER[worst_level]:
                worst_level = 'HIGH'
                zip_scan['worst_entry'] = zip_scan['unsafe_paths'][0]['entry']
        
        if zip_scan['zip_bomb_issues']:
            if self.THREAT_ORDER['CRITICAL'] > self.THREAT_ORDER[worst_level]:
                worst_level = 'CRITICAL'
                zip_scan['worst_entry'] = 'zip bomb'
        
        # A ransomware signature anywhere inside means CRITICAL
        if any(r.get('is_ransomware') or r.get('matched_families')
               for r in zip_scan['entry_results']):
            worst_level = 'CRITICAL'
        
        zip_scan['worst_threat_level'] = worst_level
        zip_scan['matched_families'] = sorted(set(families))
        
        return zip_scan
    
    def _merge_zip_scan(self, result: Dict[str, Any], zip_scan: Dict[str, Any]) -> None:
        """Fold the archive scan into the ZIP's own result (worst case wins)"""
        result['features']['zip_scan'] = {
            'entries': zip_scan['entries'],
            'scanned_entries': zip_scan['scanned_entries'],
            'unsafe_paths': zip_scan['unsafe_paths'],
            'zip_bomb_issues': zip_scan['zip_bomb_issues'],
            'worst_entry': zip_scan['worst_entry'],
            'error': zip_scan['error'],
        }
        
        base_level = result.get('threat_level', 'CLEAN')
        zip_level = zip_scan['worst_threat_level']
        
        # Worst result becomes the ZIP result
        if self.THREAT_ORDER.get(zip_level, 0) > self.THREAT_ORDER.get(base_level, 0):
            result['threat_level'] = zip_level
        
        if self.THREAT_ORDER.get(result['threat_level'], 0) >= self.THREAT_ORDER['HIGH']:
            result['is_ransomware'] = True
        
        # Record how the verdict was reached
        methods = result.setdefault('detection_methods', [])
        if zip_scan['unsafe_paths']:
            methods.append(
                f"Unsafe path(s) inside ZIP: "
                f"{', '.join(u['entry'] for u in zip_scan['unsafe_paths'])}"
            )
        if zip_scan['zip_bomb_issues']:
            methods.append("ZIP bomb indicators detected")
        if zip_scan['entry_results']:
            methods.append(
                f"Scanned {zip_scan['scanned_entries']} file(s) inside the archive"
            )
        
        for entry_result in zip_scan['entry_results']:
            if self.THREAT_ORDER.get(entry_result.get('threat_level', 'CLEAN'), 0) >= 2:
                entry_name = entry_result.get('archive_entry', '?')
                for method in entry_result.get('detection_methods', []):
                    label = f"Inside ZIP -> {entry_name}: {method}"
                    if label not in methods:
                        methods.append(label)
        
        # Union of matched families from the ZIP itself and its contents
        families = set(result.get('matched_families', []))
        families.update(zip_scan['matched_families'])
        result['matched_families'] = sorted(families)
        
        # Keep the highest confidence
        for entry_result in zip_scan['entry_results']:
            result['confidence'] = max(
                result.get('confidence', 0.0),
                entry_result.get('confidence', 0.0)
            )
        
        if zip_scan['error'] and not result.get('error'):
            result['error'] = zip_scan['error']
    
    def analyze_file(self, file_path: str, archive_depth: int = 0) -> Dict[str, Any]:
        """Main method to analyze a file for ransomware"""
        logger.info(f"Analyzing file: {file_path}")
        
        result = {
            'file_path': file_path,
            'file_name': os.path.basename(file_path),
            'is_ransomware': False,
            'confidence': 0.0,
            'threat_level': 'CLEAN',
            'detection_methods': [],
            'matched_families': [],
            'features': {},
            'recommendations': []
        }
        
        try:
            # Get file type
            if magic:
                file_type = magic.from_file(file_path, mime=True)
            else:
                # Fallback file type detection based on extension
                _, ext = os.path.splitext(file_path.lower())
                file_type_map = {
                    '.exe': 'application/x-executable',
                    '.pdf': 'application/pdf',
                    '.jpg': 'image/jpeg',
                    '.jpeg': 'image/jpeg',
                    '.png': 'image/png',
                    '.zip': 'application/zip',
                    '.doc': 'application/msword',
                    '.docx': 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
                }
                file_type = file_type_map.get(ext, 'application/octet-stream')
            
            result['file_type'] = file_type
            
            # Basic file analysis
            content_features = self.analyze_file_content(file_path)
            result['features'].update(content_features)
            
            # PE file specific analysis
            if file_type == 'application/x-executable' or file_path.endswith('.exe'):
                pe_features = self.extract_pe_features(file_path)
                result['features'].update(pe_features)
            
            # Check suspicious extension
            suspicious_ext = self.check_file_extension(file_path)
            if suspicious_ext:
                result['detection_methods'].append('Suspicious File Extension')
            
            # Signature-based detection
            if content_features['signature_matches'] > 0:
                result['detection_methods'].append('Known Ransomware Signatures')
                result['matched_families'] = content_features['matched_families']
            
            # Entropy-based detection
            if content_features['entropy'] > 7.5:  # High entropy threshold
                result['detection_methods'].append('High Entropy (Possible Encryption)')
            
            # Behavioral analysis
            if content_features['suspicious_strings'] > 5:
                result['detection_methods'].append('Suspicious String Patterns')
            
            # Calculate risk score
            risk_score = self._calculate_risk_score(result['features'], suspicious_ext)
            result['confidence'] = min(risk_score / 100.0, 1.0)
            
            # Determine threat level
            if risk_score >= 80:
                result['threat_level'] = 'CRITICAL'
                result['is_ransomware'] = True
            elif risk_score >= 60:
                result['threat_level'] = 'HIGH'
                result['is_ransomware'] = True
            elif risk_score >= 40:
                result['threat_level'] = 'MEDIUM'
            elif risk_score >= 20:
                result['threat_level'] = 'LOW'
            
            # Deep scan: analyze the files *inside* ZIP archives
            # (bounded recursion for nested archives)
            if archive_depth <= self.ZIP_MAX_DEPTH and self.is_zip_file(file_path):
                logger.info(f"ZIP detected - scanning archive contents: {file_path}")
                zip_scan = self.scan_zip_contents(file_path, depth=archive_depth)
                self._merge_zip_scan(result, zip_scan)
            
            # Generate recommendations
            result['recommendations'] = self._generate_recommendations(result)
            
        except Exception as e:
            logger.error(f"Error analyzing file {file_path}: {e}")
            result['error'] = str(e)
        
        return result
    
    def _calculate_risk_score(self, features: Dict[str, Any], suspicious_ext: bool) -> float:
        """Calculate overall risk score based on extracted features"""
        score = 0
        
        # Signature matches (highest weight)
        score += features.get('signature_matches', 0) * 30
        
        # High entropy
        entropy = features.get('entropy', 0)
        if entropy > 7.5:
            score += 25
        elif entropy > 7.0:
            score += 15
        elif entropy > 6.5:
            score += 10
        
        # Suspicious strings
        score += min(features.get('suspicious_strings', 0) * 5, 20)
        
        # Suspicious extension
        if suspicious_ext:
            score += 20
        
        # PE-specific features
        if 'max_section_entropy' in features:
            if features['max_section_entropy'] > 7.5:
                score += 15
            if features.get('suspicious_imports', 0) > 10:
                score += 10
        
        # URLs and emails (C&C communication)
        if features.get('num_urls', 0) > 0:
            score += 10
        if features.get('num_emails', 0) > 0:
            score += 5
        
        return min(score, 100)
    
    def _generate_recommendations(self, result: Dict[str, Any]) -> List[str]:
        """Generate security recommendations based on analysis"""
        recommendations = []
        
        if result['is_ransomware']:
            recommendations.extend([
                "IMMEDIATE ACTION REQUIRED: This file appears to be ransomware",
                "Do not execute this file under any circumstances",
                "Quarantine the file immediately",
                "Run a full system scan with updated antivirus software",
                "Check for any unauthorized file modifications on your system"
            ])
        elif result['threat_level'] in ['MEDIUM', 'HIGH']:
            recommendations.extend([
                "Exercise extreme caution with this file",
                "Consider running in an isolated sandbox environment",
                "Verify the file source and authenticity",
                "Scan with multiple antivirus engines"
            ])
        else:
            recommendations.append("File appears to be clean, but always exercise caution with unknown files")
        
        # ZIP-specific advice
        zip_scan = result.get('features', {}).get('zip_scan')
        if zip_scan:
            if zip_scan.get('unsafe_paths'):
                recommendations.insert(0, 
                    "UNSAFE PATHS INSIDE ZIP: This archive contains entries that would "
                    "write outside the target folder (zip slip). Do not extract it.")
            if zip_scan.get('zip_bomb_issues'):
                recommendations.insert(0,
                    "ZIP BOMB SUSPECTED: This archive declares extreme sizes/compression "
                    "ratios. Do not extract it.")
            if result['threat_level'] in ['HIGH', 'CRITICAL']:
                recommendations.append(
                    "Quarantine the COMPLETE ZIP archive, not just the extracted files.")
        
        return recommendations

# Export the main class
__all__ = ['RansomwareDetector']