# CIC-IDS2017 data source

Use `python -m src.real.download` to fetch the timestamped `GeneratedLabelledFlows.zip` from the public mirror. The downloader validates the archive SHA-256 and extracts the Wednesday capture plus the Friday DDoS and PortScan captures. The archive and extracted CSVs stay in ignored `data/real/`. To use an existing copy of the original ZIP, run `python -m src.real.download --archive PATH`. [Dataset and license](https://www.unb.ca/cic/datasets/ids-2017.html) · [Archive mirror](https://huggingface.co/datasets/bencorn/CICIDS2017)

The Canadian Institute for Cybersecurity makes this dataset available to researchers and asks users to cite the dataset and its paper. Iman Sharafaldin, Arash Habibi Lashkari, and Ali A. Ghorbani, “Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization,” ICISSP 2018. [Citation requirements](https://www.unb.ca/cic/datasets/index.html)

The selected CSVs record local capture time using a 12-hour clock without a meridiem. The capture-day windows place hours 01 through 07 in the afternoon. Cleaning retains only valid numeric flow records with a label, parses the timestamp, and removes duplicate retained rows within each file. The evaluation determines constant features from the training partition only.
