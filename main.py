import tkinter as tk
from gui import SimpleGUI

def main():
    root = tk.Tk()
    app = SimpleGUI(root)
    root.mainloop()

if __name__ ==  "__main__":
    main()