from PySide6.QtWidgets import QWidget, QVBoxLayout
from matplotlib.backends.backend_qtagg import FigureCanvasQTAgg as FigureCanvas
from matplotlib.figure import Figure
import collections

class DashboardWidget(QWidget):
    def __init__(self):
        super().__init__()
        self.layout = QVBoxLayout()
        self.setLayout(self.layout)

        # Data storage
        self.traffic_data = collections.defaultdict(int)  # IP -> Bytes

        # Matplotlib setup
        self.figure = Figure()
        self.canvas = FigureCanvas(self.figure)
        self.ax = self.figure.add_subplot(111)
        self.ax.set_title("Network Traffic by IP (Bytes)")
        self.ax.set_xlabel("IP Address")
        self.ax.set_ylabel("Total Bytes")
        
        self.layout.addWidget(self.canvas)

    def update_stats(self, ip, size):
        """Update traffic stats and redraw graph."""
        self.traffic_data[ip] += size
        
        # Redraw
        self.ax.clear()
        self.ax.set_title("Network Traffic by IP (Bytes)")
        self.ax.set_xlabel("IP Address")
        self.ax.set_ylabel("Total Bytes")
        
        ips = list(self.traffic_data.keys())
        bytes_list = list(self.traffic_data.values())
        
        # Limit to top 10 for readability
        if len(ips) > 10:
            # Sort by bytes and take top 10
            sorted_data = sorted(zip(ips, bytes_list), key=lambda x: x[1], reverse=True)[:10]
            ips, bytes_list = zip(*sorted_data)

        self.ax.bar(ips, bytes_list, color='skyblue')
        self.ax.tick_params(axis='x', rotation=45)
        self.figure.tight_layout()
        self.canvas.draw()
