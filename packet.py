from scapy.all import *
import tkinter as tk
from tkinter import messagebox
import datetime
import threading

LOG_FILE = "packet_log.txt"

class PacketSnifferGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("Network Packet Sniffer")
        self.sniffing = False

        print("WARNING: This packet sniffer is for educational purposes only.")
        print("Ensure you have explicit permission to monitor the network.")
        messagebox.showwarning(
            "Ethical Use Warning",
            "This tool is for educational purposes only. Ensure you have permission to monitor the network."
        )

        self.label = tk.Label(root, text="Network Packet Sniffer", font=("Arial", 14))
        self.label.pack(pady=10)

        self.packet_listbox = tk.Listbox(root, width=100, height=15)
        self.packet_listbox.pack(pady=10)

        self.canvas = tk.Canvas(root, width=100, height=100)
        self.canvas.pack(pady=10)
        self.draw_gradient_circle()

        self.start_button = tk.Button(root, text="Start Sniffing", command=self.start_sniffing)
        self.start_button.pack(pady=5)
        self.stop_button = tk.Button(root, text="Stop Sniffing", command=self.stop_sniffing, state="disabled")
        self.stop_button.pack(pady=5)

    def draw_gradient_circle(self):
 
        self.canvas.delete("all")
        for i in range(50, 0, -1):
            color = f"#{int(255 * (i / 50)):02x}00{int(255 * (1 - i / 50)):02x}"  
            self.canvas.create_oval(50 - i, 50 - i, 50 + i, 50 + i, fill=color, outline="")
        self.canvas_gradient = self.canvas.create_oval(10, 10, 90, 90, fill="", outline="black")

    def flash_circle(self):

        self.canvas.itemconfig(self.canvas_gradient, fill="yellow")
        self.root.after(200, lambda: self.canvas.itemconfig(self.canvas_gradient, fill=""))

    def packet_callback(self, packet):
        if self.sniffing and packet.haslayer(IP):
            try:
                src_ip = packet[IP].src
                dst_ip = packet[IP].dst
                protocol = packet[IP].proto
                proto_name = {6: "TCP", 17: "UDP", 1: "ICMP"}.get(protocol, str(protocol))
                payload = bytes(packet[IP].payload)[:50]
                payload_str = payload.hex() if payload else "No payload"

                packet_info = (
                    f"[{datetime.datetime.now()}] {src_ip} -> {dst_ip} | {proto_name} | {payload_str}"
                )

      
                self.packet_listbox.insert(tk.END, packet_info)
                self.packet_listbox.yview(tk.END)  

                self.flash_circle()

                with open(LOG_FILE, "a") as f:
                    f.write(f"[{datetime.datetime.now()}] Source IP: {src_ip} | "
                            f"Destination IP: {dst_ip} | Protocol: {proto_name} | "
                            f"Payload: {payload_str}\n")

            except Exception as e:
                error_msg = f"[{datetime.datetime.now()}] Error: {str(e)}"
                self.packet_listbox.insert(tk.END, error_msg)
                with open(LOG_FILE, "a") as f:
                    f.write(error_msg + "\n")

    def start_sniffing(self):
        if not self.sniffing:
            self.sniffing = True
            self.start_button.config(state="disabled")
            self.stop_button.config(state="normal")
            self.packet_listbox.insert(tk.END, "Starting packet sniffing...")

            self.sniff_thread = threading.Thread(target=self.sniff_packets)
            self.sniff_thread.daemon = True
            self.sniff_thread.start()

    def sniff_packets(self):
        try:
            sniff(prn=self.packet_callback, store=0, filter="ip")
        except Exception as e:
            error_msg = f"[{datetime.datetime.now()}] Sniffing Error: {str(e)}"
            self.packet_listbox.insert(tk.END, error_msg)
            with open(LOG_FILE, "a") as f:
                f.write(error_msg + "\n")

    def stop_sniffing(self):
        if self.sniffing:
            self.sniffing = False
            self.start_button.config(state="normal")
            self.stop_button.config(state="disabled")
            self.packet_listbox.insert(tk.END, "Packet sniffing stopped.")
            with open(LOG_FILE, "a") as f:
                f.write(f"[{datetime.datetime.now()}] Packet sniffer stopped\n")

if __name__ == "__main__":
    root = tk.Tk()
    app = PacketSnifferGUI(root)
    root.mainloop()