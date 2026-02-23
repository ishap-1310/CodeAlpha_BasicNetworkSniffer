from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw
import tkinter as tk
from tkinter import scrolledtext
import threading

# Global flag to stop sniffing
sniffing = False

# Packet Analysis Function
def analyze_packet(packet):
    if IP in packet:
        src = packet[IP].src
        dst = packet[IP].dst
        proto = ""

        if TCP in packet:
            proto = "TCP"
        elif UDP in packet:
            proto = "UDP"
        elif ICMP in packet:
            proto = "ICMP"
        else:
            proto = "Other"

        payload = ""
        if Raw in packet:
            payload = packet[Raw].load

        output = f"""
Source IP: {src}
Destination IP: {dst}
Protocol: {proto}
Payload: {payload}
-------------------------------------------
"""
        text_area.insert(tk.END, output)
        text_area.yview(tk.END)

# Sniffing Thread
def start_sniffing():
    global sniffing
    sniffing = True
    sniff(prn=process_packet, store=False)

def process_packet(packet):
    if sniffing:
        analyze_packet(packet)
    else:
        return True

# Start Button Function
def start():
    thread = threading.Thread(target=start_sniffing)
    thread.daemon = True
    thread.start()

# Stop Button Function
def stop():
    global sniffing
    sniffing = False

# GUI Setup
root = tk.Tk()
root.title("Basic Network Sniffer")
root.geometry("700x500")

frame = tk.Frame(root)
frame.pack(pady=10)

start_btn = tk.Button(frame, text="Start Sniffing", command=start, bg="green", fg="white")
start_btn.grid(row=0, column=0, padx=10)

stop_btn = tk.Button(frame, text="Stop Sniffing", command=stop, bg="red", fg="white")
stop_btn.grid(row=0, column=1, padx=10)

text_area = scrolledtext.ScrolledText(root, width=85, height=25)
text_area.pack()

root.mainloop()