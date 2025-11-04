"""
GUI Alert Popup Module
Displays security alerts in popup windows using tkinter
"""
import tkinter as tk
from tkinter import ttk
import threading
import time
from queue import Queue
import json

class AlertPopup:
    """Manages GUI popup alerts in a separate thread"""
    
    def __init__(self):
        self.alert_queue = Queue()
        self.running = False
        self.gui_thread = None
        
    def start(self):
        """Start the GUI alert system in a separate thread"""
        if not self.running:
            self.running = True
            self.gui_thread = threading.Thread(target=self._run_gui_loop, daemon=True)
            self.gui_thread.start()
    
    def stop(self):
        """Stop the GUI alert system"""
        self.running = False
    
    def show_alert(self, alert_type, src, dst=None, meta=None, timestamp=None):
        """
        Queue an alert to be displayed
        
        Args:
            alert_type: Type of alert (e.g., 'port_scan', 'possible_dos')
            src: Source IP address
            dst: Destination IP address (optional)
            meta: Additional metadata dictionary
            timestamp: Alert timestamp
        """
        alert_data = {
            'type': alert_type,
            'src': src,
            'dst': dst,
            'meta': meta,
            'timestamp': timestamp or time.time()
        }
        self.alert_queue.put(alert_data)
    
    def _run_gui_loop(self):
        """Main GUI loop running in separate thread"""
        while self.running:
            try:
                # Check for new alerts (non-blocking with timeout)
                if not self.alert_queue.empty():
                    alert_data = self.alert_queue.get(timeout=0.1)
                    self._create_alert_window(alert_data)
                else:
                    time.sleep(0.1)
            except Exception as e:
                print(f"[!] Alert popup error: {e}")
    
    def _create_alert_window(self, alert_data):
        """Create and display an alert popup window"""
        # Create new top-level window
        popup = tk.Tk()
        popup.title("🚨 SECURITY ALERT")
        
        # Window configuration
        popup.geometry("500x350")
        popup.configure(bg='#1a1a1a')
        popup.attributes('-topmost', True)  # Always on top
        
        # Alert type color mapping
        color_map = {
            'port_scan': '#ff9800',      # Orange
            'possible_dos': '#f44336',   # Red
            'signature_match': '#9c27b0' # Purple
        }
        
        alert_type = alert_data['type']
        alert_color = color_map.get(alert_type, '#ff5722')
        
        # Header frame
        header_frame = tk.Frame(popup, bg=alert_color, height=80)
        header_frame.pack(fill=tk.X, padx=0, pady=0)
        header_frame.pack_propagate(False)
        
        # Alert icon and title
        title_label = tk.Label(
            header_frame,
            text="🚨 SECURITY ALERT DETECTED",
            font=('Arial', 16, 'bold'),
            bg=alert_color,
            fg='white'
        )
        title_label.pack(pady=20)
        
        # Content frame
        content_frame = tk.Frame(popup, bg='#1a1a1a')
        content_frame.pack(fill=tk.BOTH, expand=True, padx=20, pady=20)
        
        # Alert details
        details = [
            ("Alert Type:", alert_type.upper().replace('_', ' ')),
            ("Timestamp:", time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(alert_data['timestamp']))),
            ("Source IP:", alert_data['src'] or 'Unknown'),
        ]
        
        if alert_data['dst']:
            details.append(("Destination IP:", alert_data['dst']))
        
        if alert_data['meta']:
            if isinstance(alert_data['meta'], dict):
                for key, value in alert_data['meta'].items():
                    details.append((f"{key.replace('_', ' ').title()}:", str(value)))
            else:
                details.append(("Details:", str(alert_data['meta'])))
        
        # Display details
        for i, (label, value) in enumerate(details):
            label_widget = tk.Label(
                content_frame,
                text=label,
                font=('Arial', 10, 'bold'),
                bg='#1a1a1a',
                fg='#bbbbbb',
                anchor='w'
            )
            label_widget.grid(row=i, column=0, sticky='w', pady=5, padx=(0, 10))
            
            value_widget = tk.Label(
                content_frame,
                text=value,
                font=('Arial', 10),
                bg='#1a1a1a',
                fg='white',
                anchor='w',
                wraplength=300
            )
            value_widget.grid(row=i, column=1, sticky='w', pady=5)
        
        # Button frame
        button_frame = tk.Frame(popup, bg='#1a1a1a')
        button_frame.pack(fill=tk.X, padx=20, pady=(0, 20))
        
        # Close button
        close_btn = tk.Button(
            button_frame,
            text="Acknowledge",
            command=popup.destroy,
            bg=alert_color,
            fg='white',
            font=('Arial', 10, 'bold'),
            relief=tk.FLAT,
            padx=20,
            pady=10,
            cursor='hand2'
        )
        close_btn.pack(side=tk.RIGHT)
        
        # Auto-close after 30 seconds
        popup.after(30000, popup.destroy)
        
        # Center window on screen
        popup.update_idletasks()
        width = popup.winfo_width()
        height = popup.winfo_height()
        x = (popup.winfo_screenwidth() // 2) - (width // 2)
        y = (popup.winfo_screenheight() // 2) - (height // 2)
        popup.geometry(f'{width}x{height}+{x}+{y}')
        
        # Play system beep (Windows)
        try:
            import winsound
            winsound.MessageBeep(winsound.MB_ICONEXCLAMATION)
        except:
            pass
        
        # Run the popup window
        popup.mainloop()


# Global instance
_alert_popup = None

def get_alert_popup():
    """Get or create the global AlertPopup instance"""
    global _alert_popup
    if _alert_popup is None:
        _alert_popup = AlertPopup()
        _alert_popup.start()
    return _alert_popup
