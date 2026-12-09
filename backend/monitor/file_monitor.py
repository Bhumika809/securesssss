"""
Real-time file system monitor that watches for new/modified files
and automatically scans them for ransomware
"""

import os
import time
import logging
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from pathlib import Path
from datetime import datetime
import sys

# Add parent directory to path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    from models.ransomware_detector import RansomwareDetector
except ImportError:
    try:
        from models.simple_detector import SimpleRansomwareDetector as RansomwareDetector
        print("⚠️  Using simplified detector")
    except ImportError as e:
        print(f"❌ Error importing detector: {e}")
        sys.exit(1)

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('file_monitor.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)


class RansomwareFileHandler(FileSystemEventHandler):
    """Handles file system events and scans files for ransomware"""
    
    def __init__(self, detector):
        super().__init__()
        self.detector = detector
        # Temporary download file extensions that will be monitored until completion
        self.temp_extensions = {
            '.tmp', '.part', '.crdownload', '.download', 
            '.partial', '.!ut', '.bc!', '.dlm'
        }
        self.scan_history = {}
        self.scanning_files = set()
        # Track downloads in progress
        self.active_downloads = {}
        self.download_check_interval = 2  # seconds
        
    def should_scan_file(self, file_path):
        """Check if file should be scanned"""
        # Skip if file doesn't exist
        if not os.path.exists(file_path):
            return False
        
        # Skip if already scanning this file
        if file_path in self.scanning_files:
            return False
            
        # Skip very small files (less than 50 bytes)
        try:
            file_size = os.path.getsize(file_path)
            if file_size < 50:
                return False
        except OSError:
            return False
            
        # Skip if recently scanned (within last 60 seconds)
        if file_path in self.scan_history:
            last_scan = self.scan_history[file_path]
            if (datetime.now() - last_scan).total_seconds() < 60:
                logger.debug(f"File recently scanned: {file_path}")
                return False
                
        return True
    
    def is_temp_file(self, file_path):
        """Check if file is a temporary download file"""
        return any(file_path.lower().endswith(ext) for ext in self.temp_extensions)
    
    def on_created(self, event):
        """Called when a file is created"""
        if event.is_directory:
            return
            
        file_path = event.src_path
        filename = os.path.basename(file_path)
        
        # Check if it's a temporary download file
        if self.is_temp_file(file_path):
            logger.info(f"📥 Download started: {filename} (waiting for completion...)")
            print(f"📥 Download detected: {filename} - Waiting for completion...")
            # Track this download
            self.active_downloads[file_path] = {
                'detected_at': datetime.now(),
                'last_size': 0,
                'filename': filename
            }
            return
        
        logger.info(f"📥 New file detected: {filename}")
        print(f"\n📥 NEW FILE: {filename}")
        
        # Wait for file to be fully written
        time.sleep(2)
        
        if self.should_scan_file(file_path):
            self.scan_file(file_path)
    
    def on_modified(self, event):
        """Called when a file is modified"""
        if event.is_directory:
            return
            
        file_path = event.src_path
        
        # Check if this is a tracked download file being updated
        if file_path in self.active_downloads:
            try:
                current_size = os.path.getsize(file_path)
                self.active_downloads[file_path]['last_size'] = current_size
            except OSError:
                pass
            return
        
        # Only scan if file is stable (download complete) and not a temp file
        if not self.is_temp_file(file_path) and self.should_scan_file(file_path) and self.is_file_stable(file_path):
            self.scan_file(file_path)
    
    def on_deleted(self, event):
        """Called when a file is deleted (or renamed during download completion)"""
        if event.is_directory:
            return
        
        file_path = event.src_path
        
        # If this was a tracked temp file, it might have been renamed to final file
        if file_path in self.active_downloads:
            download_info = self.active_downloads.pop(file_path)
            filename = download_info['filename']
            logger.info(f"📥 Download completed: {filename} - Checking for final file...")
            print(f"📥 Download completed: {filename} - Scanning now...")
            
            # Try to find the final file
            # Common pattern: temp file deleted and real file created
            # We'll scan any new file in the same directory
            parent_dir = os.path.dirname(file_path)
            base_name = os.path.splitext(filename)[0]
            
            # Wait a moment for the final file to appear
            time.sleep(1)
            
            # Look for potential final files in the same directory
            try:
                for entry in os.listdir(parent_dir):
                    entry_path = os.path.join(parent_dir, entry)
                    if os.path.isfile(entry_path) and not self.is_temp_file(entry_path):
                        # Check if this file was created recently (within last 5 seconds)
                        try:
                            file_mtime = os.path.getmtime(entry_path)
                            if time.time() - file_mtime < 5:
                                # This is likely the completed download
                                logger.info(f"✅ Found completed file: {entry}")
                                print(f"\n✅ Download complete: {entry} - Starting scan...")
                                time.sleep(1)  # Let file stabilize
                                if self.should_scan_file(entry_path):
                                    self.scan_file(entry_path)
                        except OSError:
                            pass
            except OSError as e:
                logger.error(f"Error checking directory: {e}")
    
    def is_file_stable(self, file_path, check_interval=1, max_checks=3):
        """Check if file size is stable (download complete)"""
        try:
            prev_size = os.path.getsize(file_path)
            time.sleep(check_interval)
            
            for _ in range(max_checks):
                current_size = os.path.getsize(file_path)
                if current_size == prev_size:
                    return True
                prev_size = current_size
                time.sleep(check_interval)
            
            return False
        except OSError:
            return False
    
    def scan_file(self, file_path):
        """Scan a file for ransomware"""
        self.scanning_files.add(file_path)
        
        try:
            filename = os.path.basename(file_path)
            logger.info(f"🔍 Scanning: {filename}")
            
            # Visual separator
            print(f"\n{'='*60}")
            print(f"🔍 SCANNING: {filename}")
            print(f"{'='*60}")
            
            # Perform ransomware analysis
            result = self.detector.analyze_file(file_path)
            
            # Update scan history
            self.scan_history[file_path] = datetime.now()
            
            # Get results
            is_threat = result.get('is_ransomware', False)
            threat_level = result.get('threat_level', 'UNKNOWN')
            confidence = result.get('confidence', 0)
            detection_methods = result.get('detection_methods', [])
            
            # Display result with color coding
            if is_threat:
                # RED SCREEN ALERT FOR THREATS
                print(f"\n{'🚨'*30}")
                print(f"{'█'*60}")
                print(f"{'█'*60}")
                print(f"█{'':^58}█")
                print(f"█{' ⚠️  RANSOMWARE DETECTED! ⚠️ ':^58}█")
                print(f"█{'':^58}█")
                print(f"{'█'*60}")
                print(f"{'█'*60}")
                print(f"{'🚨'*30}\n")
                
                print(f"File: {filename}")
                print(f"Threat Level: {threat_level}")
                print(f"Confidence: {confidence:.1f}%")
                
                if detection_methods:
                    print(f"\nDetection Methods:")
                    for method in detection_methods:
                        print(f"  ⚠️  {method}")
                
                print(f"\n{'='*60}\n")
                
                # Quarantine high-risk files
                if threat_level in ['HIGH', 'CRITICAL']:
                    print(f"🔒 QUARANTINING FILE...")
                    self.quarantine_file(file_path, result)
                else:
                    print(f"⚠️  File flagged but not quarantined (threat level: {threat_level})")
                    print(f"   Please review this file manually!")
                    
            else:
                # GREEN SUCCESS FOR SAFE FILES
                print(f"\n{'✅'*20}")
                print(f"✅ FILE IS SAFE ✅")
                print(f"{'✅'*20}\n")
                print(f"File: {filename}")
                print(f"Status: CLEAN")
                print(f"Confidence: {confidence:.1f}%")
                print(f"\n{'='*60}\n")
                
        except Exception as e:
            logger.error(f"❌ Error scanning {file_path}: {e}")
            print(f"\n{'❌'*20}")
            print(f"❌ SCAN ERROR")
            print(f"File: {os.path.basename(file_path)}")
            print(f"Error: {e}")
            print(f"{'❌'*20}\n")
        finally:
            self.scanning_files.discard(file_path)
    
    def quarantine_file(self, file_path, scan_result):
        """Move dangerous file to quarantine folder"""
        quarantine_dir = os.path.join(os.path.dirname(__file__), '..', 'quarantine')
        os.makedirs(quarantine_dir, exist_ok=True)
        
        try:
            filename = os.path.basename(file_path)
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            quarantine_filename = f"{timestamp}_{filename}"
            quarantine_path = os.path.join(quarantine_dir, quarantine_filename)
            
            # Move file to quarantine
            os.rename(file_path, quarantine_path)
            
            # BIG RED ALERT
            print(f"\n{'🔴'*30}")
            print(f"{'█'*60}")
            print(f"█{' FILE HAS BEEN QUARANTINED! ':^58}█")
            print(f"█{' DO NOT OPEN OR RESTORE! ':^58}█")
            print(f"{'█'*60}")
            print(f"{'🔴'*30}\n")
            
            print(f"Original File: {filename}")
            print(f"Quarantine Location: {quarantine_path}")
            print(f"Threat Level: {scan_result.get('threat_level')}")
            print(f"Confidence: {scan_result.get('confidence', 0):.1f}%")
            
            if scan_result.get('matched_families'):
                print(f"\nDetected Ransomware Families:")
                for family in scan_result.get('matched_families', []):
                    print(f"  🦠 {family}")
            
            print(f"\n{'🔴'*30}\n")
            
            logger.warning(f"File quarantined: {file_path} -> {quarantine_path}")
            
            # Save quarantine report
            report_path = quarantine_path + ".report.txt"
            with open(report_path, 'w') as f:
                f.write(f"{'='*60}\n")
                f.write(f"QUARANTINE REPORT - DO NOT RESTORE THIS FILE\n")
                f.write(f"{'='*60}\n\n")
                f.write(f"Original File: {filename}\n")
                f.write(f"Quarantine Time: {datetime.now().isoformat()}\n")
                f.write(f"Threat Level: {scan_result.get('threat_level')}\n")
                f.write(f"Confidence: {scan_result.get('confidence', 0):.1f}%\n")
                f.write(f"\nDetection Methods:\n")
                for method in scan_result.get('detection_methods', []):
                    f.write(f"  - {method}\n")
                f.write(f"\nMatched Ransomware Families:\n")
                for family in scan_result.get('matched_families', []):
                    f.write(f"  - {family}\n")
                f.write(f"\nRecommendations:\n")
                for rec in scan_result.get('recommendations', []):
                    f.write(f"  - {rec}\n")
                f.write(f"\n{'='*60}\n")
                f.write(f"KEEP THIS FILE QUARANTINED\n")
                f.write(f"{'='*60}\n")
            
        except Exception as e:
            logger.error(f"Failed to quarantine file: {e}")
            print(f"\n❌ QUARANTINE FAILED: {e}")
            print(f"⚠️  MANUALLY DELETE THIS FILE: {file_path}\n")


class FileMonitorService:
    """Background service for real-time file monitoring"""
    
    def __init__(self, watch_folders=None):
        logger.info("Initializing File Monitor Service...")
        try:
            self.detector = RansomwareDetector()
            logger.info("✅ Ransomware detector initialized")
        except Exception as e:
            logger.error(f"Failed to initialize detector: {e}")
            raise
            
        self.observer = Observer()
        self.watch_folders = watch_folders or self.get_default_folders()
        self.is_running = False
        
    def get_default_folders(self):
        """Get default folders to monitor"""
        user_home = str(Path.home())
        folders = [
            os.path.join(user_home, 'Downloads'),
            os.path.join(user_home, 'Documents'),
            os.path.join(user_home, 'Desktop'),
        ]
        
        # Add WhatsApp download folders if they exist
        whatsapp_folders = [
            os.path.join(user_home, 'Downloads', 'WhatsApp'),
            os.path.join(user_home, 'Pictures', 'WhatsApp'),
            os.path.join(user_home, 'Documents', 'WhatsApp'),
        ]
        folders.extend(whatsapp_folders)
        
        # Only return folders that exist
        existing_folders = [f for f in folders if os.path.exists(f)]
        
        if not existing_folders:
            logger.warning("No default folders found!")
        
        return existing_folders
    
    def start(self):
        """Start the file monitoring service"""
        print("\n" + "="*60)
        print("🛡️  CyberScan Pro - Real-time Ransomware Protection")
        print("="*60)
        print("Version: 1.0.0")
        print(f"Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print("="*60)
        
        event_handler = RansomwareFileHandler(self.detector)
        
        print("\n📁 Monitoring Folders:")
        for folder in self.watch_folders:
            print(f"   ✓ {folder}")
            try:
                self.observer.schedule(event_handler, folder, recursive=False)
                logger.info(f"Monitoring: {folder}")
            except Exception as e:
                logger.error(f"Failed to monitor {folder}: {e}")
                print(f"   ❌ Error: {e}")
        
        try:
            self.observer.start()
            self.is_running = True
            
            print("\n" + "="*60)
            print("✅ Monitor is running...")
            print("   - Files will be scanned automatically when downloaded")
            print("   - Dangerous files will be quarantined")
            print("   - Press Ctrl+C to stop")
            print("="*60 + "\n")
            
            logger.info("File monitor started successfully")
            
        except Exception as e:
            logger.error(f"Failed to start observer: {e}")
            print(f"❌ Failed to start monitor: {e}")
            raise
    
    def stop(self):
        """Stop the file monitoring service"""
        print("\n" + "="*60)
        print("🛑 Stopping CyberScan Pro Monitor...")
        print("="*60)
        
        self.observer.stop()
        self.observer.join()
        self.is_running = False
        
        print("✅ Monitor stopped")
        logger.info("File monitor stopped")
    
    def run(self):
        """Run the service (blocking)"""
        try:
            self.start()
            while self.is_running:
                time.sleep(1)
        except KeyboardInterrupt:
            self.stop()
        except Exception as e:
            logger.error(f"Monitor error: {e}")
            print(f"\n❌ Error: {e}")
            self.stop()


def main():
    """Main entry point for the file monitor"""
    import argparse
    
    parser = argparse.ArgumentParser(
        description='CyberScan Pro - Real-time Ransomware Monitor',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Examples:
  python file_monitor.py
  python file_monitor.py --folders "C:\\MyFolder"
  python file_monitor.py --folders "C:\\Downloads" "C:\\Documents"
        '''
    )
    parser.add_argument(
        '--folders',
        nargs='+',
        help='Custom folders to monitor (default: Downloads, Documents, Desktop)'
    )
    
    args = parser.parse_args()
    
    try:
        # Create and start the monitor service
        monitor = FileMonitorService(watch_folders=args.folders)
        monitor.run()
    except Exception as e:
        print(f"\n❌ Fatal Error: {e}")
        logger.error(f"Fatal error: {e}")
        sys.exit(1)


if __name__ == '__main__':
    main()
