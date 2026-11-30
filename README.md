# Beyond the Breach
### Cybersecurity Vulnerability Intelligence & Risk Analysis

## 1. Project Overview

Beyond the Breach is a Python-based cybersecurity vulnerability intelligence and risk analysis project. It analyzes vulnerabilities listed in the CISA Known Exploited Vulnerabilities (KEV) Catalog and presents important findings through an interactive Streamlit dashboard.

The project helps users explore affected vendors, products, vulnerability types, ransomware associations, and remediation timelines.

## 2. Problem Statement

Cybersecurity vulnerability information is available in large datasets, making it difficult to identify patterns and understand important security trends.

This project uses data analysis and visualization to organize vulnerability information and make it easier to explore.

## 3. Objectives

- Analyze vulnerabilities listed in the CISA KEV Catalog.
- Identify the most affected vendors and products.
- Examine common vulnerability types using CWE categories.
- Analyze vulnerabilities associated with known ransomware campaigns.
- Explore remediation timelines and required actions.
- Build an interactive dashboard for vulnerability intelligence.

## 4. Dataset

**Source:** CISA Known Exploited Vulnerabilities Catalog

Dataset URL: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json

The dataset contains vulnerability identifiers, affected vendors and products, descriptions, required actions, due dates, ransomware classification, and CWE information.

## 5. Technologies Used

- Python
- Pandas
- NumPy
- Plotly
- Matplotlib
- Seaborn
- Streamlit
- Google Colab
- Visual Studio Code

## 6. Methodology

1. Dataset collection from the CISA KEV Catalog.
2. Data cleaning and preprocessing.
3. Handling missing and duplicate records.
4. Feature engineering, including yearAdded, monthAdded, remediationDays, actionCategory, and hasCWE.
5. Exploratory Data Analysis (EDA).
6. Data visualization.
7. Development of an interactive Streamlit dashboard.

## 7. Dashboard Modules

### Overview
Displays key vulnerability statistics, yearly trends, ransomware classification, and top affected vendors.

### Vulnerability Intelligence
Explores affected vendors, products, yearly vulnerability additions, and common CWE categories.

### Ransomware Intelligence
Examines ransomware classifications, associated CWE categories, yearly trends, and vendor comparisons.

### Remediation Intelligence
Analyzes remediation intervals, required action categories, and end-of-life product vendors.

## 8. Key Findings

- The analyzed dataset contains 1,808 vulnerability records.
- Microsoft has the highest number of listed vulnerabilities among the vendors in the dataset.
- CWE-20 is the most frequently occurring CWE category in the overall analysis.
- 362 records are classified as associated with known ransomware campaigns.
- The median interval between catalog addition and required due date is 21 days.
- Vendor updates and vendor mitigations account for most required actions.

## 9. How to Run the Project

### Step 1: Clone or download the project.

### Step 2: Create and activate a virtual environment.

```bash
python -m venv venv
```

Windows PowerShell:

```powershell
.\venv\Scripts\Activate.ps1
```

### Step 3: Install dependencies.

```bash
pip install -r requirements.txt
```

### Step 4: Run the dashboard.

```bash
python -m streamlit run app.py
```

## 10. Project Limitations

- The CISA KEV Catalog includes vulnerabilities known to have been exploited; it does not represent all existing vulnerabilities.
- Unknown ransomware classification does not mean that ransomware was not involved.
- Remediation days represent the interval between catalog addition and the required due date, not actual patching time.
- CWE occurrence counts may include multiple CWE entries for one vulnerability.
- The 2026 data represents an incomplete year.

## 11. Future Scope

- Integration of additional vulnerability databases.
- CVSS-based severity analysis.
- Advanced vulnerability prioritization.
- Automated dataset updates.
- Enhanced security risk reporting.

## 12. Conclusion

Beyond the Breach demonstrates how Python-based data analysis and interactive visualization can help explore cybersecurity vulnerability information. It provides an accessible way to examine vulnerability trends, ransomware associations, affected vendors, and remediation requirements.