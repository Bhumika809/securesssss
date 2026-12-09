import React, { useCallback, useState } from 'react';
import { useDropzone } from 'react-dropzone';
import { Upload, File, Shield, AlertTriangle, CheckCircle, X } from 'lucide-react';
import { Card } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Progress } from '@/components/ui/progress';
import { Badge } from '@/components/ui/badge';
import { useToast } from '@/hooks/use-toast';

interface ScanResult {
  filename: string;
  file_size: number;
  file_type: string;
  is_ransomware: boolean;
  threat_level: 'CLEAN' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  confidence: number;
  detection_methods: string[];
  matched_families: string[];
  recommendations: string[];
  scan_timestamp: string;
}

interface FileData {
  file: File;
  status: 'pending' | 'scanning' | 'completed' | 'error';
  progress: number;
  scanResult?: ScanResult;
  scanId?: string;
  error?: string;
}

const API_BASE_URL = 'http://localhost:5000/api';

export const FileUpload = () => {
  const [files, setFiles] = useState<FileData[]>([]);
  const [isScanning, setIsScanning] = useState(false);
  const { toast } = useToast();

  const onDrop = useCallback((acceptedFiles: File[]) => {
    const newFiles = acceptedFiles.map(file => ({
      file,
      status: 'pending' as const,
      progress: 0,
    }));
    setFiles(prev => [...prev, ...newFiles]);
  }, []);

  const { getRootProps, getInputProps, isDragActive } = useDropzone({
    onDrop,
    accept: {
      '*/*': []
    },
    maxSize: 100 * 1024 * 1024, // 100MB limit
  });

  const uploadAndScanFile = async (fileData: FileData, index: number): Promise<void> => {
    try {
      // Update status to scanning
      setFiles(prev => prev.map((f, i) => 
        i === index ? { ...f, status: 'scanning' as const, progress: 10 } : f
      ));

      const formData = new FormData();
      formData.append('file', fileData.file);

      // Upload and scan file
      const response = await fetch(`${API_BASE_URL}/upload`, {
        method: 'POST',
        body: formData,
      });

      setFiles(prev => prev.map((f, i) => 
        i === index ? { ...f, progress: 70 } : f
      ));

      if (!response.ok) {
        const errorData = await response.json();
        throw new Error(errorData.error || `HTTP error! status: ${response.status}`);
      }

      const result = await response.json();
      
      setFiles(prev => prev.map((f, i) => 
        i === index ? { ...f, progress: 100 } : f
      ));

      if (result.success) {
        setFiles(prev => prev.map((f, i) => 
          i === index ? { 
            ...f, 
            status: 'completed' as const,
            progress: 100,
            scanResult: result.result,
            scanId: result.scan_id
          } : f
        ));

        // Show toast notification for threats
        if (result.result.is_ransomware) {
          toast({
            title: "⚠️ Threat Detected",
            description: `${fileData.file.name} - ${result.result.threat_level} risk level`,
            variant: "destructive",
          });
        } else {
          toast({
            title: "✅ File Clean",
            description: `${fileData.file.name} appears to be safe`,
            variant: "default",
          });
        }
      } else {
        throw new Error(result.error || 'Unknown error occurred');
      }
    } catch (error) {
      console.error('Error scanning file:', error);
      setFiles(prev => prev.map((f, i) => 
        i === index ? { 
          ...f, 
          status: 'error' as const,
          progress: 0,
          error: error instanceof Error ? error.message : 'Unknown error'
        } : f
      ));

      toast({
        title: "Scan Failed",
        description: `Failed to scan ${fileData.file.name}: ${error instanceof Error ? error.message : 'Unknown error'}`,
        variant: "destructive",
      });
    }
  };

  const scanFiles = async () => {
    setIsScanning(true);
    
    const pendingFiles = files
      .map((f, index) => ({ fileData: f, index }))
      .filter(({ fileData }) => fileData.status === 'pending');

    // Process files concurrently (but limit concurrent uploads)
    const BATCH_SIZE = 3; // Process 3 files at a time
    for (let i = 0; i < pendingFiles.length; i += BATCH_SIZE) {
      const batch = pendingFiles.slice(i, i + BATCH_SIZE);
      await Promise.all(
        batch.map(({ fileData, index }) => uploadAndScanFile(fileData, index))
      );
    }
    
    setIsScanning(false);
  };

  const removeFile = (index: number) => {
    setFiles(prev => prev.filter((_, i) => i !== index));
  };

  const clearFiles = () => {
    setFiles([]);
  };

  const getThreatBadgeVariant = (level: string) => {
    switch (level) {
      case 'CLEAN': return 'outline';
      case 'LOW': return 'secondary';
      case 'MEDIUM': return 'default';
      case 'HIGH': return 'destructive';
      case 'CRITICAL': return 'destructive';
      default: return 'secondary';
    }
  };

  const getStatusIcon = (status: FileData['status'], scanResult?: ScanResult) => {
    switch (status) {
      case 'scanning':
        return <Shield className="h-4 w-4 text-primary animate-spin" />;
      case 'completed':
        return scanResult?.is_ransomware 
          ? <AlertTriangle className="h-4 w-4 text-destructive" />
          : <CheckCircle className="h-4 w-4 text-green-600" />;
      case 'error':
        return <X className="h-4 w-4 text-destructive" />;
      default:
        return <File className="h-4 w-4 text-muted-foreground" />;
    }
  };

  const formatFileSize = (bytes: number): string => {
    const sizes = ['Bytes', 'KB', 'MB', 'GB'];
    if (bytes === 0) return '0 Byte';
    const i = Math.floor(Math.log(bytes) / Math.log(1024));
    return Math.round(bytes / Math.pow(1024, i) * 100) / 100 + ' ' + sizes[i];
  };

  return (
    <div className="space-y-6">
      {/* Upload Zone */}
      <Card className="glass-card" style={{ backgroundColor: '#f9f8f5' }}>
        <div
          {...getRootProps()}
          className={`p-8 border-2 border-dashed rounded-lg transition-all duration-300 cursor-pointer text-center ${
            isDragActive
              ? 'border-primary bg-primary/5'
              : 'border-muted-foreground/25 hover:border-primary/50'
          }`}
        >
          <input {...getInputProps()} />
          <Upload className="mx-auto h-12 w-12 text-primary mb-4" />
          <h3 className="text-lg font-semibold mb-2">
            {isDragActive ? 'Drop files here' : 'Drag & drop files to scan'}
          </h3>
          <p className="text-muted-foreground mb-4">
            Upload any file type (.exe, .png, .pdf, etc.) for advanced ransomware analysis
          </p>
          <p className="text-sm text-muted-foreground mb-4">
            Maximum file size: 100MB
          </p>
          <Button variant="outline" className="border-primary text-primary hover:bg-primary hover:text-primary-foreground">
            Select Files
          </Button>
        </div>
      </Card>

      {/* File List */}
      {files.length > 0 && (
        <Card className="glass-card p-6" style={{ backgroundColor: '#f9f8f5' }}>
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-lg font-semibold flex items-center gap-2">
              <Shield className="h-5 w-5" />
              Scan Results ({files.length} files)
            </h3>
            <div className="flex gap-2">
              <Button
                onClick={scanFiles}
                disabled={isScanning || files.every(f => f.status !== 'pending')}
                className="bg-primary hover:bg-primary/90"
              >
                {isScanning ? 'Scanning...' : 'Start Scan'}
              </Button>
              <Button variant="outline" onClick={clearFiles}>
                Clear All
              </Button>
            </div>
          </div>

          <div className="space-y-3">
            {files.map((fileData, index) => (
              <div
                key={index}
                className={`p-4 rounded-lg border transition-all duration-300 ${
                  fileData.status === 'completed' && fileData.scanResult?.is_ransomware
                    ? 'border-destructive/50 bg-destructive/5 threat-glow'
                    : fileData.status === 'completed' && !fileData.scanResult?.is_ransomware
                    ? 'border-green-500/50 bg-green-500/5 safe-glow'
                    : fileData.status === 'error'
                    ? 'border-red-500/50 bg-red-500/5'
                    : 'border-border bg-card/50'
                }`}
              >
                <div className="flex items-center justify-between mb-2">
                  <div className="flex items-center gap-3">
                    {getStatusIcon(fileData.status, fileData.scanResult)}
                    <div className="flex-1 min-w-0">
                      <p className="font-medium truncate max-w-xs">
                        {fileData.file.name}
                      </p>
                      <p className="text-sm text-muted-foreground">
                        {formatFileSize(fileData.file.size)}
                        {fileData.scanResult?.file_type && ` • ${fileData.scanResult.file_type}`}
                      </p>
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    {fileData.status === 'completed' && fileData.scanResult && (
                      <Badge variant={getThreatBadgeVariant(fileData.scanResult.threat_level)}>
                        {fileData.scanResult.threat_level}
                      </Badge>
                    )}
                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={() => removeFile(index)}
                      className="h-8 w-8 p-0"
                    >
                      <X className="h-4 w-4" />
                    </Button>
                  </div>
                </div>

                {fileData.status === 'scanning' && (
                  <div className="space-y-2">
                    <Progress value={fileData.progress} className="scan-pulse" />
                    <p className="text-sm text-primary">
                      Analyzing file for ransomware... {fileData.progress}%
                    </p>
                  </div>
                )}

                {fileData.status === 'error' && (
                  <div className="mt-2 p-3 bg-destructive/10 border border-destructive/20 rounded">
                    <p className="text-sm font-medium text-destructive">
                      ❌ Scan Failed: {fileData.error}
                    </p>
                  </div>
                )}

                {fileData.status === 'completed' && fileData.scanResult && (
                  <div className="mt-3 space-y-2">
                    {fileData.scanResult.is_ransomware ? (
                      <div className="p-3 bg-destructive/10 border border-destructive/20 rounded">
                        <div className="flex items-center justify-between mb-2">
                          <p className="text-sm font-medium text-destructive">
                            🚨 Ransomware Detected
                          </p>
                          <span className="text-sm text-muted-foreground">
                            Confidence: {Math.round(fileData.scanResult.confidence * 100)}%
                          </span>
                        </div>
                        
                        {fileData.scanResult.detection_methods.length > 0 && (
                          <div className="mb-2">
                            <p className="text-xs text-muted-foreground mb-1">Detection Methods:</p>
                            <div className="flex flex-wrap gap-1">
                              {fileData.scanResult.detection_methods.map((method, idx) => (
                                <Badge key={idx} variant="secondary" className="text-xs">
                                  {method}
                                </Badge>
                              ))}
                            </div>
                          </div>
                        )}

                        {fileData.scanResult.matched_families.length > 0 && (
                          <div className="mb-2">
                            <p className="text-xs text-muted-foreground mb-1">Threat Families:</p>
                            <div className="flex flex-wrap gap-1">
                              {fileData.scanResult.matched_families.map((family, idx) => (
                                <Badge key={idx} variant="destructive" className="text-xs">
                                  {family}
                                </Badge>
                              ))}
                            </div>
                          </div>
                        )}

                        {fileData.scanResult.recommendations.length > 0 && (
                          <div>
                            <p className="text-xs text-muted-foreground mb-1">Recommendations:</p>
                            <ul className="text-xs text-destructive space-y-1">
                              {fileData.scanResult.recommendations.slice(0, 3).map((rec, idx) => (
                                <li key={idx}>• {rec}</li>
                              ))}
                            </ul>
                          </div>
                        )}
                      </div>
                    ) : (
                      <div className="p-3 bg-green-500/10 border border-green-500/20 rounded">
                        <div className="flex items-center justify-between">
                          <p className="text-sm font-medium text-green-600">
                            ✅ File appears to be clean
                          </p>
                          <span className="text-sm text-muted-foreground">
                            Confidence: {Math.round(fileData.scanResult.confidence * 100)}%
                          </span>
                        </div>
                        <p className="text-xs text-green-600 mt-1">
                          No ransomware signatures or suspicious patterns detected
                        </p>
                      </div>
                    )}
                  </div>
                )}
              </div>
            ))}
          </div>

          {/* Summary Statistics */}
          {files.some(f => f.status === 'completed') && (
            <div className="mt-6 pt-4 border-t border-border">
              <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-center">
                <div>
                  <p className="text-2xl font-bold text-primary">
                    {files.filter(f => f.status === 'completed').length}
                  </p>
                  <p className="text-sm text-muted-foreground">Scanned</p>
                </div>
                <div>
                  <p className="text-2xl font-bold text-green-600">
                    {files.filter(f => f.status === 'completed' && !f.scanResult?.is_ransomware).length}
                  </p>
                  <p className="text-sm text-muted-foreground">Clean</p>
                </div>
                <div>
                  <p className="text-2xl font-bold text-destructive">
                    {files.filter(f => f.status === 'completed' && f.scanResult?.is_ransomware).length}
                  </p>
                  <p className="text-sm text-muted-foreground">Threats</p>
                </div>
                <div>
                  <p className="text-2xl font-bold text-muted-foreground">
                    {files.filter(f => f.status === 'error').length}
                  </p>
                  <p className="text-sm text-muted-foreground">Errors</p>
                </div>
              </div>
            </div>
          )}
        </Card>
      )}
    </div>
  );
};