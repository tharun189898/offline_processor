#!/usr/bin/env python3
"""
Offline VirtuAlert Data Collection and Upload System

This script processes zip files collected from offline VirtuAlert devices and uploads
the data using the VirtruSense data collection API. It extracts data from:
- alertLogs (primary source - 30 day retention)
- curlLogs (secondary - may be missing due to retention policies)
- displayLogs (supplementary information)

Usage:
    python3 offline_data_processor.py --zip-file /path/to/device_logs.zip --upload
    python3 offline_data_processor.py --zip-dir /path/to/zip_files/ --upload --environment test
    python3 offline_data_processor.py --zip-file device.zip --metadata-only
    python3 offline_data_processor.py --zip-dir devices/ --upload --environment prod --client-id my_client
"""

import argparse
import base64
import json
import re
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional
import requests
import time
import logging

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('offline_data_processor.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

# Data retention policy from C++ code analysis
ALERT_LOG_RETENTION_DAYS = 30  # AlertLogWriterSettings: 2592000 seconds = 30 days
CURL_LOG_RETENTION_MB = 2048   # LogWriterSettings: 2GB total size limit
GENERAL_LOG_RETENTION_DAYS = 30 # LogWriterSettings: 2592000 seconds = 30 days

# API Configuration - VSTSentry Official Specification
API_ENDPOINTS = {
    "test": "https://test-datasentry.vstalert.com/action",
    "demo": "https://demo-datasentry.vstalert.com/action", 
    "live": "https://live-datasentry-new.vstalert.com/action",
    "prod": "https://datasentry.vstalert.com/action"
}

API_KEYS = {
    "test": "a7f4c2e3-1f96-4f89-bce7-8d0a52a5d921",
    "demo": "e6b90f15-8f7b-43e1-a385-6beaa9f2fdf6",
    "live": "d20e3c87-6c1c-4c62-96c9-4dc5edc8f115",
    "prod": "d20e3c87-6c1c-4c62-96c9-4dc5edc8f115"
}

DEFAULT_ENVIRONMENT = "test"
CLIENT_VERSION = "v1"

# Event mappings from C++ analysis
SYSTEM_EVENT_MAPPINGS = {
    "on_bed": {"event_status": "on", "monitoringType": "bed"},
    "on_chair": {"event_status": "on", "monitoringType": "chair"}, 
    "on_fall": {"event_status": "on", "monitoringType": "fall"},
    "off": {"event_status": "off", "monitoringType": "notValid"},
    "monitoring_bed": {"event_status": "monitoring", "monitoringType": "bed"},
    "monitoring_chair": {"event_status": "monitoring", "monitoringType": "chair"},
    "monitoring_fall": {"event_status": "monitoring", "monitoringType": "fall"},
    "nurse_pause": {"event_status": "off", "monitoringType": "notValid"}
}

ALERT_TYPES = [
    "fallen", "gettingOutBed", "gettingOutChair", "gotOutsideBed",
    "pressureInjury", "sittingInChair", "slidingOutChair"
]


class OfflineDataProcessor:
    def __init__(self, environment: str = DEFAULT_ENVIRONMENT, client_id: str = "offline_processor"):
        self.environment = environment
        self.api_url = API_ENDPOINTS[environment]
        self.api_key = API_KEYS[environment]
        self.client_id = client_id
        self.processed_devices = []
        self.upload_stats = {"success": 0, "failed": 0, "total_events": 0}
        
    def extract_zip_file(self, zip_path: Path, extract_dir: Path) -> bool:
        """Extract zip file and return True if successful."""
        try:
            with zipfile.ZipFile(zip_path, 'r') as zip_ref:
                zip_ref.extractall(extract_dir)
            logger.info(f"Extracted {zip_path} to {extract_dir}")
            return True
        except Exception as e:
            logger.error(f"Failed to extract {zip_path}: {e}")
            return False
    
    def get_epoch_ms(self, timestamp_str: str) -> int:
        """Convert timestamp string to epoch milliseconds."""
        try:
            # Handle different timestamp formats
            if len(timestamp_str.split('-')) >= 5:  # YYYY-MM-DD-HH:MM:SS-TZTZ
                parts = timestamp_str.split('-')
                formatted = f"{parts[0]}-{parts[1]}-{parts[2]} {parts[3]}-{parts[4]}"
            else:
                formatted = timestamp_str
            
            # Parse with timezone
            dt = datetime.strptime(formatted, "%Y-%m-%d %H:%M:%S%z")
            return int(dt.timestamp() * 1000)
        except:
            # Fallback: assume CDT timezone (-0500)
            try:
                dt = datetime.strptime(formatted.split('-')[0], "%Y-%m-%d %H:%M:%S")
                # Add CDT offset (-5 hours)
                import pytz
                cdt = pytz.timezone('US/Central')
                dt = cdt.localize(dt)
                return int(dt.timestamp() * 1000)
            except:
                logger.warning(f"Could not parse timestamp: {timestamp_str}")
                return int(time.time() * 1000)  # Use current time as fallback
    
    def parse_alert_logs(self, alert_log_files: List[Path]) -> List[Dict]:
        """Parse alert log files and extract events."""
        events = []
        
        for log_file in alert_log_files:
            logger.info(f"Processing alert log: {log_file}")
            
            try:
                with open(log_file, 'r') as f:
                    lines = f.readlines()
                
                i = 0
                while i < len(lines):
                    line = lines[i].strip()
                    
                    # Skip empty lines
                    if not line:
                        i += 1
                        continue
                    
                    # Check for timestamp line (format: YYYY_MM_DD-HH:MM:SS-TZTZ)
                    if line.count('_') >= 2 and line.count('-') >= 2:
                        # Convert timestamp format
                        timestamp = line.replace('_', '-')
                        parts = timestamp.split('-')
                        if len(parts) >= 4:
                            timestamp = f"{parts[0]}-{parts[1]}-{parts[2]} {parts[3]}-{parts[4]}"
                        
                        # Check for event JSON on next line
                        if i + 1 < len(lines):
                            try:
                                event_data = json.loads(lines[i + 1].strip())
                                raw_event = event_data.get('event', '')
                                
                                # Handle nested event structure
                                if isinstance(raw_event, dict):
                                    # This is an alert event with nested structure
                                    event_type = raw_event.get('alertType', 'unknown_alert')
                                    # Pass the full alert data for conversion
                                    event_json = self.convert_to_sentry_format(
                                        event_type, timestamp, raw_event
                                    )
                                else:
                                    # This is a simple system event (string)
                                    event_type = raw_event
                                    event_json = self.convert_to_sentry_format(
                                        event_type, timestamp, event_data
                                    )
                                
                                if event_json:
                                    events.append(event_json)
                                
                                i += 2  # Skip both timestamp and JSON lines
                            except json.JSONDecodeError:
                                i += 1
                        else:
                            i += 1
                    else:
                        i += 1
                        
            except Exception as e:
                logger.error(f"Error processing {log_file}: {e}")
        
        logger.info(f"Extracted {len(events)} events from alert logs")
        return events
    
    def parse_curl_logs(self, curl_log_files: List[Path]) -> List[Dict]:
        """Parse curl log files to supplement missing alert log data."""
        events = []
        
        for log_file in curl_log_files:
            logger.info(f"Processing curl log: {log_file}")
            
            try:
                with open(log_file, 'r') as f:
                    lines = f.readlines()
                
                for line in lines:
                    line = line.strip()
                    
                    # Look for Request lines with JSON data
                    if ', Request, ' in line and '{"Action":' in line:
                        try:
                            # Extract timestamp and JSON
                            parts = line.split(', ')
                            if len(parts) >= 5:
                                timestamp = parts[0]
                                json_part = line.split('{"Action":')[1]
                                json_data = '{"Action":' + json_part
                                
                                curl_event = json.loads(json_data)
                                
                                # Extract and decode XML data
                                if curl_event.get('Action') == 'keyboard_event':
                                    xml_data = curl_event.get('Params', {}).get('xmlstring', '')
                                    if xml_data:
                                        decoded_xml = base64.b64decode(xml_data).decode('utf-8')
                                        event_json = self.parse_xml_to_sentry_format(decoded_xml, timestamp)
                                        if event_json:
                                            events.append(event_json)
                                            
                        except Exception as e:
                            logger.debug(f"Could not parse curl log line: {e}")
                            
            except Exception as e:
                logger.error(f"Error processing {log_file}: {e}")
        
        logger.info(f"Extracted {len(events)} events from curl logs")
        return events
    
    def parse_xml_to_sentry_format(self, xml_str: str, timestamp: str) -> Optional[Dict]:
        """Parse XML string and convert to sentry format."""
        try:
            # Simple XML parsing for keyboard_event
            if 'keyboard_event' in xml_str:
                # Extract attributes using string parsing (simple approach)
                event_status = self.extract_xml_attr(xml_str, 'event_status')
                monitoring_type = self.extract_xml_attr(xml_str, 'monitoringType')
                serial_number = self.extract_xml_attr(xml_str, 'serialNumber')
                epoch_ms = self.extract_xml_attr(xml_str, 'epoch_ms')
                
                # Ensure epoch_ms is integer
                if epoch_ms:
                    epoch_ms = int(float(epoch_ms)) if isinstance(epoch_ms, str) else int(epoch_ms)
                else:
                    epoch_ms = self.get_epoch_ms(timestamp)
                    epoch_ms = int(float(epoch_ms)) if isinstance(epoch_ms, str) else int(epoch_ms)
                
                return {
                    "epoch_ms": epoch_ms,
                    "event_status": event_status or "unknown",
                    "monitoringType": monitoring_type or "notValid",
                    "serialNumber": serial_number or self.device_serial or "unknown",
                    "time": timestamp
                }
        except Exception as e:
            logger.debug(f"Could not parse XML: {e}")
            
        return None
    
    def extract_xml_attr(self, xml_str: str, attr_name: str) -> Optional[str]:
        """Extract attribute value from XML string."""
        try:
            start = xml_str.find(f'{attr_name}="')
            if start != -1:
                start += len(f'{attr_name}="')
                end = xml_str.find('"', start)
                if end != -1:
                    return xml_str[start:end]
        except:
            pass
        return None
    
    def convert_to_sentry_format(self, event_type: str, timestamp: str, original_data: Dict) -> Optional[Dict]:
        """Convert alert log event to VSTSentry data collection format."""
        try:
            epoch_ms = self.get_epoch_ms(timestamp)
            if epoch_ms is None:
                return None
            # Ensure epoch_ms is always an integer
            epoch_ms = int(float(epoch_ms)) if isinstance(epoch_ms, str) else int(epoch_ms)
            
            # Handle system events
            if event_type in SYSTEM_EVENT_MAPPINGS:
                mapping = SYSTEM_EVENT_MAPPINGS[event_type]
                return {
                    "epoch_ms": epoch_ms,
                    "event_status": mapping["event_status"],
                    "event_type": "keyboard_event",  # Fixed: system events are keyboard_events
                    "monitoringType": mapping["monitoringType"],
                    "serialNumber": self.device_serial or "00000511",  # Use extracted device serial
                    "time": timestamp
                }
            
            # Handle alert events
            elif event_type in ALERT_TYPES:
                # Extract additional alert fields if available
                alert_data = {
                    "epoch_ms": epoch_ms,
                    "event_status": "alert",
                    "event_type": "alert",  # Fixed: set to "alert" category
                    "alertType": event_type,  # Fixed: specific alert type goes here
                    "monitoringType": "alert",
                    "serialNumber": self.device_serial or "00000511",
                    "time": timestamp
                }
                
                # Add optional alert-specific fields from original_data
                if isinstance(original_data, dict):
                    if "riskLevel" in original_data:
                        alert_data["riskLevel"] = original_data["riskLevel"]
                    if "currentRiskLevel" in original_data:
                        alert_data["currentRiskLevel"] = original_data["currentRiskLevel"]
                    if "sentOut" in original_data:
                        alert_data["sentOut"] = original_data["sentOut"]
                
                return alert_data
            
            # Handle other events as keyboard events
            else:
                return {
                    "epoch_ms": epoch_ms,
                    "event_status": "unknown",
                    "event_type": "keyboard_event",  # Fixed: categorize as keyboard_event
                    "monitoringType": "notValid",
                    "serialNumber": self.device_serial or "00000511",
                    "time": timestamp
                }
                
        except Exception as e:
            logger.error(f"Error converting event {event_type}: {e}")
            return None
    
    def merge_and_deduplicate_events(self, alert_events: List[Dict], curl_events: List[Dict]) -> List[Dict]:
        """Merge events from different sources and remove duplicates."""
        all_events = alert_events + curl_events
        
        # Sort by timestamp
        all_events.sort(key=lambda x: int(x.get('epoch_ms', 0)))
        
        # Simple deduplication based on timestamp and event type
        seen = set()
        unique_events = []
        
        for event in all_events:
            key = f"{event.get('epoch_ms')}_{event.get('event_status')}_{event.get('monitoringType', '')}"
            if key not in seen:
                seen.add(key)
                unique_events.append(event)
        
        logger.info(f"Merged {len(all_events)} events, {len(unique_events)} unique events after deduplication")
        return unique_events
    
    def extract_device_info(self, extract_dir: Path) -> Dict:
        """Extract comprehensive device information and metadata from logs."""
        device_info = {
            "serial_number": "unknown",
            "device_type": "VirtuAlert",
            "platform": "unknown",
            "software_version": "unknown",
            "data_collection_date": datetime.now().isoformat(),
            "log_date_range": {"start": None, "end": None},
            "log_file_counts": {},
            "zip_file_info": {},
            "settings_snapshot": {},
            "collection_metadata": {}
        }
        
        # Extract metadata from various sources
        device_info.update(self._extract_serial_number(extract_dir))
        device_info.update(self._extract_platform_info(extract_dir))
        device_info.update(self._extract_version_info(extract_dir))
        device_info.update(self._extract_date_range(extract_dir))
        device_info.update(self._extract_file_statistics(extract_dir))
        device_info.update(self._extract_settings_info(extract_dir))
        device_info.update(self._extract_system_info(extract_dir))
        
        return device_info
    
    def _extract_serial_number(self, extract_dir: Path) -> Dict:
        """Extract serial number from various sources."""
        metadata = {"serial_sources": []}
        
        # Method 1: From alert logs
        serial_from_logs = self._find_serial_in_logs(extract_dir)
        if serial_from_logs:
            metadata["serial_number"] = serial_from_logs
            metadata["serial_sources"].append("alert_logs")
        
        # Method 2: From settings files
        serial_from_settings = self._find_serial_in_settings(extract_dir)
        if serial_from_settings:
            metadata["serial_number"] = serial_from_settings
            metadata["serial_sources"].append("settings_files")
        
        # Method 3: From zip file name pattern
        serial_from_filename = self._extract_serial_from_filename(extract_dir)
        if serial_from_filename:
            if "serial_number" not in metadata:
                metadata["serial_number"] = serial_from_filename
            metadata["serial_sources"].append("filename")
        
        return metadata
    
    def _find_serial_in_logs(self, extract_dir: Path) -> Optional[str]:
        """Find serial number in log files."""
        # Look for serialNumber in alert logs
        for log_file in extract_dir.rglob("*alertLog*.txt"):
            try:
                with open(log_file, 'r') as f:
                    content = f.read()
                    # Look for JSON with serialNumber
                    matches = re.findall(r'"serialNumber":\s*"([^"]+)"', content)
                    if matches:
                        return matches[0]
            except:
                continue
        
        # Look for serialNumber in curl logs  
        for log_file in extract_dir.rglob("*events*.txt"):
            try:
                with open(log_file, 'r') as f:
                    content = f.read()
                    # Look for base64 decoded content with serialNumber
                    matches = re.findall(r'serialNumber="([^"]+)"', content)
                    if matches:
                        return matches[0]
            except:
                continue
                
        return None
    
    def _find_serial_in_settings(self, extract_dir: Path) -> Optional[str]:
        """Find serial number in settings files."""
        settings_patterns = [
            "**/VsAlertSettings*.xml",
            "**/per-site-settings*.json",
            "**/*settings*.xml",
            "**/*config*.xml"
        ]
        
        for pattern in settings_patterns:
            for settings_file in extract_dir.glob(pattern):
                try:
                    with open(settings_file, 'r') as f:
                        content = f.read()
                        # Look for various serial number patterns
                        patterns = [
                            r'serialNumber["\s]*[=:]["\s]*([^"\s<>]+)',
                            r'sensor_serialNumber["\s]*[=:]["\s]*([^"\s<>]+)',
                            r'deviceId["\s]*[=:]["\s]*([^"\s<>]+)',
                            r'<serialNumber>([^<]+)</serialNumber>'
                        ]
                        for pattern in patterns:
                            matches = re.findall(pattern, content, re.IGNORECASE)
                            if matches:
                                return matches[0]
                except:
                    continue
        
        return None
    
    def _extract_serial_from_filename(self, extract_dir: Path) -> Optional[str]:
        """Extract serial from parent directory or zip filename patterns."""
        # Common patterns: device_XXXXX, sensor_XXXXX, unit_XXXXX
        path_str = str(extract_dir)
        patterns = [
            r'device[_-](\d+)',
            r'sensor[_-](\d+)', 
            r'unit[_-](\d+)',
            r'vstalert[_-](\d+)',
            r'(\d{5,8})'  # 5-8 digit numbers
        ]
        
        for pattern in patterns:
            matches = re.findall(pattern, path_str, re.IGNORECASE)
            if matches:
                return matches[0].zfill(8)  # Pad to 8 digits
        
        return None
    
    def _extract_platform_info(self, extract_dir: Path) -> Dict:
        """Extract platform information (NUC, Orbbec, Persee)."""
        metadata = {"platform_sources": []}
        
        # Look in build info, settings, or log headers
        platform_files = list(extract_dir.rglob("*build*")) + list(extract_dir.rglob("*version*"))
        
        for file_path in platform_files:
            try:
                with open(file_path, 'r') as f:
                    content = f.read().lower()
                    if 'nuc' in content:
                        metadata["platform"] = "NUC"
                        metadata["platform_sources"].append(str(file_path.name))
                    elif 'persee' in content:
                        metadata["platform"] = "Persee"  
                        metadata["platform_sources"].append(str(file_path.name))
                    elif 'orbbec' in content:
                        metadata["platform"] = "Orbbec"
                        metadata["platform_sources"].append(str(file_path.name))
            except:
                continue
        
        # Look in alert start logs for platform info
        for log_file in extract_dir.rglob("*alert*start*.txt"):
            try:
                with open(log_file, 'r') as f:
                    first_lines = f.read(1000).lower()
                    if 'nuc' in first_lines:
                        metadata["platform"] = "NUC"
                        metadata["platform_sources"].append("alert_start_log")
                    elif 'persee' in first_lines:
                        metadata["platform"] = "Persee"
                        metadata["platform_sources"].append("alert_start_log")
            except:
                continue
                
        return metadata
    
    def _extract_version_info(self, extract_dir: Path) -> Dict:
        """Extract software version information."""
        metadata = {"version_sources": []}
        
        # Look for version in various files
        version_files = (
            list(extract_dir.rglob("*version*")) +
            list(extract_dir.rglob("*build*")) + 
            list(extract_dir.rglob("*alert*start*.txt"))
        )
        
        for file_path in version_files:
            try:
                with open(file_path, 'r') as f:
                    content = f.read()
                    # Look for version patterns
                    patterns = [
                        r'version["\s]*[=:]["\s]*([v]?\d+\.\d+[\.\d]*)',
                        r'v(\d{4}-\d{2}-\d{2}-[a-f0-9]{7,8})',
                        r'build["\s]*[=:]["\s]*([^\s"<>]+)',
                        r'VirtuAlert[Oo]rbbec["\s]*[=:]["\s]*([^\s"<>]+)'
                    ]
                    for pattern in patterns:
                        matches = re.findall(pattern, content, re.IGNORECASE)
                        if matches:
                            metadata["software_version"] = matches[0]
                            metadata["version_sources"].append(str(file_path.name))
                            break
            except:
                continue
                
        return metadata
    
    def _extract_date_range(self, extract_dir: Path) -> Dict:
        """Extract the date range covered by the logs."""
        metadata = {"log_date_range": {"start": None, "end": None}}
        dates = []
        
        # Extract dates from filenames
        for log_file in extract_dir.rglob("*.txt"):
            # Look for date patterns in filename
            date_patterns = [
                r'(\d{4})_(\d{2})_(\d{2})',  # YYYY_MM_DD
                r'(\d{4})-(\d{2})-(\d{2})',  # YYYY-MM-DD
            ]
            
            for pattern in date_patterns:
                matches = re.findall(pattern, str(log_file))
                for match in matches:
                    try:
                        date_str = f"{match[0]}-{match[1]}-{match[2]}"
                        dates.append(date_str)
                    except:
                        continue
        
        # Extract dates from log content timestamps
        for log_file in extract_dir.rglob("*alertLog*.txt"):
            try:
                with open(log_file, 'r') as f:
                    content = f.read()
                    # Look for timestamp patterns
                    timestamp_patterns = [
                        r'(\d{4}-\d{2}-\d{2}) \d{2}:\d{2}:\d{2}',
                        r'(\d{4}_\d{2}_\d{2})-\d{2}:\d{2}:\d{2}'
                    ]
                    
                    for pattern in timestamp_patterns:
                        matches = re.findall(pattern, content)
                        for match in matches:
                            date_str = match.replace('_', '-')
                            dates.append(date_str)
            except:
                continue
        
        if dates:
            dates = sorted(set(dates))
            metadata["log_date_range"]["start"] = dates[0]
            metadata["log_date_range"]["end"] = dates[-1]
            metadata["log_days_covered"] = len(set(dates))
        
        return metadata
    
    def _extract_file_statistics(self, extract_dir: Path) -> Dict:
        """Extract statistics about log files."""
        metadata = {"log_file_counts": {}, "file_sizes": {}}
        
        file_types = {
            "alert_logs": "*alertLog*.txt",
            "curl_logs": "*events*.txt", 
            "display_logs": "*display*.txt",
            "debug_logs": "*debug*.txt",
            "chair_logs": "*chair*.txt",
            "settings_files": "*.xml",
            "json_files": "*.json"
        }
        
        total_size = 0
        for file_type, pattern in file_types.items():
            files = list(extract_dir.rglob(pattern))
            metadata["log_file_counts"][file_type] = len(files)
            
            type_size = sum(f.stat().st_size for f in files if f.is_file())
            metadata["file_sizes"][file_type] = {
                "bytes": type_size,
                "mb": round(type_size / (1024 * 1024), 2)
            }
            total_size += type_size
        
        metadata["total_size"] = {
            "bytes": total_size,
            "mb": round(total_size / (1024 * 1024), 2)
        }
        
        return metadata
    
    def _extract_settings_info(self, extract_dir: Path) -> Dict:
        """Extract key settings information."""
        metadata = {"settings_snapshot": {}}
        
        # Look for key settings in XML files
        settings_files = list(extract_dir.rglob("*.xml")) + list(extract_dir.rglob("*settings*.json"))
        
        key_settings = [
            "enableCurlUpload", "enableFallAlert", "riskLevel",
            "muteAlertAudioOtherThanFall", "roomNo", "monitoringMode"
        ]
        
        for settings_file in settings_files:
            try:
                with open(settings_file, 'r') as f:
                    content = f.read()
                    
                    for setting in key_settings:
                        # Look for setting patterns
                        patterns = [
                            rf'{setting}["\s]*[=:]["\s]*"?([^"<>\s]+)"?',
                            rf'<{setting}>([^<]+)</{setting}>'
                        ]
                        
                        for pattern in patterns:
                            matches = re.findall(pattern, content, re.IGNORECASE)
                            if matches:
                                metadata["settings_snapshot"][setting] = matches[0]
                                break
            except:
                continue
        
        return metadata
    
    def _extract_system_info(self, extract_dir: Path) -> Dict:
        """Extract system and collection metadata."""
        metadata = {
            "collection_metadata": {
                "zip_extracted_at": datetime.now().isoformat(),
                "extraction_path": str(extract_dir),
                "total_directories": len(list(extract_dir.rglob("**/"))),
                "total_files": len(list(extract_dir.rglob("*"))),
                "collection_method": "greengrass_component"
            }
        }
        
        # Try to find collection timestamp from zip modification time
        zip_info_file = extract_dir / "collection_info.txt"
        if zip_info_file.exists():
            try:
                with open(zip_info_file, 'r') as f:
                    metadata["collection_metadata"]["original_collection"] = f.read().strip()
            except:
                pass
        
        return metadata
    
    def create_sentry_payload(self, events: List[Dict], device_info: Dict) -> Dict:
        """Create the payload in offshore team's exact format."""
        # Generate unique batch ID
        batch_id = f"batch_{int(time.time())}_{device_info.get('serial_number', 'unknown')}"
        
        # Convert events to offshore team format
        formatted_events = []
        event_types_for_metadata = set()
        
        for event in events:
            # Base event with required fields per offshore spec
            formatted_event = {
                "event_type": event.get("event_type", "keyboard_event"),
                "time": event["time"],
                "epoch_ms": event["epoch_ms"],
                "event_status": event["event_status"],
                "reason": "system_generated",  # Default reason as per spec
                "monitoringType": event["monitoringType"]
            }
            
            # Add alert-specific fields only for alert events
            if event.get("event_type") == "alert":
                formatted_event["alertType"] = event.get("alertType", "unknown")
                formatted_event["riskLevel"] = event.get("riskLevel", "highRisk")
                event_types_for_metadata.add("alert")
            elif event.get("event_type") == "keyboard_event":
                event_types_for_metadata.add("keyboard_event")
            else:
                # Handle any other event types
                event_types_for_metadata.add(event.get("event_type", "keyboard_event"))
            
            # Note: serialNumber removed from events, will be in headers
            formatted_events.append(formatted_event)
        
        # Get timestamps for metadata
        timestamps = [e["time"] for e in formatted_events]
        timestamps.sort()
        
        # Return in exact offshore team format
        return {
            "batch_id": batch_id,
            "client_id": self.client_id,
            "timestamp": datetime.now().strftime('%Y-%m-%dT%H:%M:%SZ'),  # ISO format timestamp
            "events": formatted_events,  # "events" not "eventBatch"
            "metadata": {
                "total_events": len(formatted_events),
                "first_event_timestamp": timestamps[0] if timestamps else "",
                "last_event_timestamp": timestamps[-1] if timestamps else "",
                "event_types": sorted(list(event_types_for_metadata))
            }
        }
    
    def validate_metadata(self, device_info: Dict) -> Dict:
        """Validate and enhance metadata quality."""
        validation = {
            "validation_status": "passed",
            "warnings": [],
            "confidence_score": 100
        }
        
        # Check critical fields
        if device_info.get("serial_number") == "unknown":
            validation["warnings"].append("Serial number could not be determined")
            validation["confidence_score"] -= 30
        
        if device_info.get("platform") == "unknown":
            validation["warnings"].append("Platform type could not be determined")  
            validation["confidence_score"] -= 20
        
        if not device_info.get("log_date_range", {}).get("start"):
            validation["warnings"].append("Log date range could not be determined")
            validation["confidence_score"] -= 15
        
        if device_info.get("log_file_counts", {}).get("alert_logs", 0) == 0:
            validation["warnings"].append("No alert logs found")
            validation["confidence_score"] -= 25
        
        if validation["confidence_score"] < 50:
            validation["validation_status"] = "low_confidence"
        elif validation["confidence_score"] < 80:
            validation["validation_status"] = "medium_confidence"
        
        device_info["metadata_validation"] = validation
        return device_info
    
    def export_metadata_only(self, zip_path: Path) -> Dict:
        """Extract and export only metadata without processing events."""
        logger.info(f"Extracting metadata from: {zip_path}")
        
        extract_dir = Path("temp_extract") / zip_path.stem
        extract_dir.mkdir(parents=True, exist_ok=True)
        
        try:
            if not self.extract_zip_file(zip_path, extract_dir):
                return {"status": "failed", "error": "extraction_failed"}
            
            device_info = self.extract_device_info(extract_dir)
            device_info = self.validate_metadata(device_info)
            
            # Save metadata
            metadata_file = Path("metadata_only") / f"{zip_path.stem}_metadata.json"
            metadata_file.parent.mkdir(exist_ok=True)
            
            with open(metadata_file, 'w') as f:
                json.dump(device_info, f, indent=2)
            
            logger.info(f"Metadata saved to {metadata_file}")
            return {"status": "success", "metadata_file": str(metadata_file), "device_info": device_info}
            
        except Exception as e:
            logger.error(f"Error extracting metadata from {zip_path}: {e}")
            return {"status": "failed", "error": str(e)}
            
        finally:
            import shutil
            try:
                shutil.rmtree(extract_dir)
            except:
                pass
    
    def upload_to_api(self, payload: Dict, serial_number: str, retry_count: int = 3) -> bool:
        """Upload payload to the VSTSentry data collection API."""
        headers = {
            "Content-Type": "text/plain",
            "Authorization": self.api_key,  # Plain key, not Bearer
            "X-SerialNumber": serial_number,
            "X-Client-Version": CLIENT_VERSION
        }
        
        for attempt in range(retry_count):
            try:
                logger.info(f"Uploading {len(payload['events'])} events for device {serial_number} (attempt {attempt + 1})")
                
                response = requests.post(
                    self.api_url,
                    data=json.dumps(payload),
                    headers=headers,
                    timeout=30
                )
                
                if response.status_code == 200:
                    logger.info(f"Successfully uploaded data for device {serial_number}")
                    self.upload_stats["success"] += 1
                    self.upload_stats["total_events"] += len(payload["events"])
                    return True
                else:
                    logger.warning(f"Upload failed with status {response.status_code}: {response.text}")
                    
            except Exception as e:
                logger.error(f"Upload attempt {attempt + 1} failed: {e}")
                
            if attempt < retry_count - 1:
                time.sleep(5 * (attempt + 1))  # Exponential backoff
        
        self.upload_stats["failed"] += 1
        return False
    
    def process_device_zip(self, zip_path: Path, upload: bool = False) -> Dict:
        """Process a single device zip file."""
        logger.info(f"Processing device zip: {zip_path}")
        
        # Create extraction directory
        extract_dir = Path("temp_extract") / zip_path.stem
        extract_dir.mkdir(parents=True, exist_ok=True)
        
        try:
            # Extract zip file
            if not self.extract_zip_file(zip_path, extract_dir):
                return {"status": "failed", "error": "extraction_failed"}
            
            # Find log files
            alert_log_files = list(extract_dir.rglob("*alertLog*.txt"))
            curl_log_files = list(extract_dir.rglob("*events*.txt"))
            display_log_files = list(extract_dir.rglob("*display*.txt"))
            
            logger.info(f"Found {len(alert_log_files)} alert logs, {len(curl_log_files)} curl logs, {len(display_log_files)} display logs")
            
            # Extract device metadata first to get serial number
            device_info = self.extract_device_info(extract_dir)
            # Set device serial from extracted metadata
            self.device_serial = device_info.get('serial_number', '10176994')
            
            # Parse events (alert logs as primary source)
            alert_events = self.parse_alert_logs(alert_log_files)
            # Parse curl logs for validation/comparison only
            curl_events = self.parse_curl_logs(curl_log_files)
            
            # Use alert events as primary source, log curl stats for validation
            logger.info(f"Alert logs: {len(alert_events)} events, Curl logs: {len(curl_events)} events")
            all_events = alert_events
            
            # Extract device info
            device_info = self.extract_device_info(extract_dir)
            device_info = self.validate_metadata(device_info)
            
            # Create payload
            payload = self.create_sentry_payload(all_events, device_info)
            
            # Save processed data locally
            output_file = Path("processed_data") / f"{zip_path.stem}_processed.json"
            output_file.parent.mkdir(exist_ok=True)
            
            with open(output_file, 'w') as f:
                json.dump(payload, f, indent=2)
            
            logger.info(f"Saved processed data to {output_file}")
            
            result = {
                "status": "success",
                "device": zip_path.stem,
                "events_count": len(all_events),
                "output_file": str(output_file),
                "uploaded": False
            }
            
            # Upload if requested
            if upload and all_events:
                serial_number = device_info.get("serial_number", zip_path.stem)
                upload_success = self.upload_to_api(payload, serial_number)
                result["uploaded"] = upload_success
            
            self.processed_devices.append(result)
            return result
            
        except Exception as e:
            logger.error(f"Error processing {zip_path}: {e}")
            return {"status": "failed", "error": str(e)}
            
        finally:
            # Cleanup extraction directory
            import shutil
            try:
                shutil.rmtree(extract_dir)
            except:
                pass
    
    def process_directory(self, zip_dir: Path, upload: bool = False) -> List[Dict]:
        """Process all zip files in a directory."""
        zip_files = list(zip_dir.glob("*.zip"))
        logger.info(f"Found {len(zip_files)} zip files to process")
        
        results = []
        for zip_file in zip_files:
            result = self.process_device_zip(zip_file, upload)
            results.append(result)
        
        return results
    
    def generate_report(self) -> str:
        """Generate a processing report."""
        report = f"""
Offline Data Processing Report
Generated: {datetime.now().isoformat()}

Processing Summary:
- Total devices processed: {len(self.processed_devices)}
- Successful uploads: {self.upload_stats['success']}
- Failed uploads: {self.upload_stats['failed']}
- Total events uploaded: {self.upload_stats['total_events']}

Device Details:
"""
        
        for device in self.processed_devices:
            report += f"- {device['device']}: {device['events_count']} events, "
            report += f"uploaded: {device.get('uploaded', 'N/A')}\n"
        
        return report


def main():
    parser = argparse.ArgumentParser(description='Process offline VirtuAlert data and upload to sentry API')
    parser.add_argument('--zip-file', type=Path, help='Process a single zip file')
    parser.add_argument('--zip-dir', type=Path, help='Process all zip files in directory')
    parser.add_argument('--upload', action='store_true', help='Upload processed data to API')
    parser.add_argument('--metadata-only', action='store_true', help='Extract metadata only, no event processing')
    parser.add_argument('--environment', default=DEFAULT_ENVIRONMENT, 
                        choices=['test', 'demo', 'live', 'prod'],
                        help='API environment (test, demo, live, prod)')
    parser.add_argument('--client-id', default='offline_processor', help='Client ID for API requests')
    parser.add_argument('--report', action='store_true', help='Generate processing report')
    
    args = parser.parse_args()
    
    if not args.zip_file and not args.zip_dir:
        parser.error("Must specify either --zip-file or --zip-dir")
    
    # Create processor
    processor = OfflineDataProcessor(args.environment, args.client_id)
    
    # Process files
    if args.metadata_only:
        if args.zip_file:
            result = processor.export_metadata_only(args.zip_file)
            print(f"Metadata extracted from {args.zip_file}: {result}")
        elif args.zip_dir:
            zip_files = list(args.zip_dir.glob("*.zip"))
            for zip_file in zip_files:
                result = processor.export_metadata_only(zip_file)
                print(f"Metadata extracted from {zip_file.name}: {result['status']}")
    else:
        if args.zip_file:
            result = processor.process_device_zip(args.zip_file, args.upload)
            print(f"Processed {args.zip_file}: {result}")
        
        elif args.zip_dir:
            results = processor.process_directory(args.zip_dir, args.upload)
            print(f"Processed {len(results)} devices")
    
    # Generate report
    if args.report:
        report = processor.generate_report()
        print(report)
        
        with open('processing_report.txt', 'w') as f:
            f.write(report)
        print("Report saved to processing_report.txt")


if __name__ == "__main__":
    main()