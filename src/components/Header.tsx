import React from 'react';
import { Shield, Zap } from 'lucide-react';

export const Header = () => {
  return (
    <header className="sticky top-0 z-50 border-b border-border/30 bg-transparent backdrop-blur-md shadow-sm">
      <div className="container mx-auto px-4 py-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="relative">
              <Shield className="h-8 w-8 text-primary" />
              <Zap className="h-4 w-4 text-warning absolute -top-1 -right-1" />
            </div>
            <div>
              <h1 className="text-xl font-bold text-primary">
                CyberScan Pro
              </h1>
              <p className="text-xs text-muted-foreground">Advanced Malware Detection</p>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <div className="hidden sm:flex items-center gap-2 text-sm">
              <div className="w-2 h-2 bg-success rounded-full animate-pulse"></div>
              <span className="text-success">Protected</span>
            </div>
          </div>
        </div>
      </div>
    </header>
  );
};