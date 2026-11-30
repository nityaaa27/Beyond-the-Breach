
import plotly.express as px
import ast
import streamlit as st
import pandas as pd

# Page configuration
st.set_page_config(
    page_title="Beyond the Breach",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom CSS
st.markdown("""
<style>
.stApp {
    background-color: #160D12;
    color: #F8EAF0;
}

[data-testid="stSidebar"] {
    background-color: #28121D;
    border-right: 1px solid #57283D;
}

h1, h2, h3 {
    color: #F5DCE6 !important;
}

p, label, span {
    color: #E8D5DE;
}

[data-testid="stMetric"] {
    background-color: #321725;
    border: 1px solid #713B55;
    padding: 20px;
    border-radius: 12px;
}

[data-testid="stMetricValue"] {
    color: #FFB6CF;
}

[data-testid="stMetricLabel"] {
    color: #E8C3D2;
}

hr {
    border-color: #713B55;
}
</style>
""", unsafe_allow_html=True)


# Load dataset
df = pd.read_csv("beyond_the_breach_cleaned.csv")


# CWE parsing function
def parse_cwe(value):
    if isinstance(value, list):
        return value

    try:
        result = ast.literal_eval(value)
        return result if isinstance(result, list) else []
    except (ValueError, SyntaxError, TypeError):
        return []


# Sidebar
st.sidebar.title("🛡️ Beyond the Breach")
st.sidebar.caption("Cybersecurity Intelligence Platform")
st.sidebar.divider()

page = st.sidebar.radio(
    "NAVIGATION",
    [
        "Overview",
        "Vulnerability Intelligence",
        "Ransomware Intelligence",
        "Remediation Intelligence"
    ]
)

st.sidebar.divider()
st.sidebar.caption("Data Source: CISA Known Exploited Vulnerabilities")


# Interactive Dashboard Filters
st.sidebar.divider()
st.sidebar.subheader("Data Filters")

df_all = df.copy()

# Year filter
year_options = sorted(
    df_all["yearAdded"].dropna().astype(int).unique()
)

selected_years = st.sidebar.multiselect(
    "Select Year",
    options=year_options,
    default=[]
)

# Vendor filter
vendor_options = sorted(
    df_all["vendorProject"].dropna().unique()
)

selected_vendors = st.sidebar.multiselect(
    "Select Vendors",
    options=vendor_options,
    default=[]
)

# Ransomware filter
ransomware_options = sorted(
    df_all["knownRansomwareCampaignUse"].dropna().unique()
)

selected_ransomware = st.sidebar.multiselect(
    "Ransomware Classification",
    options=ransomware_options,
    default=[]
)

st.sidebar.caption("Leave filters empty to include all data.")


# Apply filters
df = df_all.copy()

if selected_years:
    df = df[df["yearAdded"].isin(selected_years)]

if selected_vendors:
    df = df[df["vendorProject"].isin(selected_vendors)]

if selected_ransomware:
    df = df[
        df["knownRansomwareCampaignUse"].isin(selected_ransomware)
    ]


# Filter Summary
st.sidebar.divider()
st.sidebar.metric("Filtered Records", len(df))


# Download Filtered Dataset
csv_data = df.to_csv(index=False).encode("utf-8")

st.sidebar.download_button(
    label="📥 Download Filtered Data",
    data=csv_data,
    file_name="beyond_the_breach_filtered.csv",
    mime="text/csv",
    use_container_width=True
)


# =====================================================
# 1. OVERVIEW PAGE
# =====================================================

if page == "Overview":

    st.title("🛡️ Beyond the Breach")
    st.subheader(
        "Cybersecurity Vulnerability Intelligence & Risk Analysis"
    )

    st.divider()

    st.header("Security Overview")

    total_vulnerabilities = df["cveID"].nunique()
    total_vendors = df["vendorProject"].nunique()

    known_ransomware = (
        df["knownRansomwareCampaignUse"] == "Known"
    ).sum()

    missing_cwe = (df["hasCWE"] == False).sum()

    col1, col2, col3, col4 = st.columns(4)

    col1.metric("Total Vulnerabilities", total_vulnerabilities)
    col2.metric("Vendors Affected", total_vendors)
    col3.metric("Known Ransomware", known_ransomware)
    col4.metric("Without CWE Data", missing_cwe)

    st.divider()

    # Overview Analytics
    st.header("📈 Security Analytics")

    if not df.empty:

        col1, col2 = st.columns(2)

        # Yearly Trend
        with col1:

            st.subheader("Year-wise Vulnerabilities")

            overview_yearly = (
                df.groupby("yearAdded")
                .size()
                .reset_index(name="Count")
            )

            fig = px.line(
                overview_yearly,
                x="yearAdded",
                y="Count",
                markers=True,
                template="plotly_dark",
                color_discrete_sequence=["#FFB6CF"]
            )

            fig.update_layout(
                paper_bgcolor="#160D12",
                plot_bgcolor="#160D12"
            )

            st.plotly_chart(fig, use_container_width=True)

        # Ransomware Distribution
        with col2:

            st.subheader("Ransomware Classification")

            overview_ransomware = (
                df["knownRansomwareCampaignUse"]
                .value_counts()
                .reset_index()
            )

            overview_ransomware.columns = [
                "Classification", "Count"
            ]

            fig = px.pie(
                overview_ransomware,
                names="Classification",
                values="Count",
                hole=0.5,
                template="plotly_dark",
                color_discrete_sequence=[
                    "#FFB6CF", "#713B55"
                ]
            )

            fig.update_layout(
                paper_bgcolor="#160D12"
            )

            st.plotly_chart(fig, use_container_width=True)

        # Top Vendors
        st.subheader("Top 10 Affected Vendors")

        overview_vendors = (
            df["vendorProject"]
            .value_counts()
            .head(10)
            .reset_index()
        )

        overview_vendors.columns = ["Vendor", "Count"]

        fig = px.bar(
            overview_vendors,
            x="Count",
            y="Vendor",
            orientation="h",
            template="plotly_dark",
            color="Count",
            color_continuous_scale=[
                "#713B55", "#FFB6CF"
            ]
        )

        fig.update_layout(
            paper_bgcolor="#160D12",
            plot_bgcolor="#160D12",
            yaxis={"categoryorder": "total ascending"}
        )

        st.plotly_chart(fig, use_container_width=True)

        # Dataset Preview
        st.divider()
        st.subheader("Dataset Preview")

        st.dataframe(
            df.head(10),
            use_container_width=True
        )

        st.caption(
            f"Dataset contains {df.shape[0]} records "
            f"and {df.shape[1]} columns."
        )

    else:
        st.warning("No records match the selected filters.")


# =====================================================
# 2. VULNERABILITY INTELLIGENCE PAGE
# =====================================================

elif page == "Vulnerability Intelligence":

    st.title("🔍 Vulnerability Intelligence")

    st.write(
        "Explore affected vendors, products, yearly trends "
        "and vulnerability types."
    )

    st.divider()

    if not df.empty:

        # Top 10 Vendors
        st.subheader("Top 10 Affected Vendors")

        vendor_counts = (
            df["vendorProject"]
            .value_counts()
            .head(10)
            .reset_index()
        )

        vendor_counts.columns = [
            "Vendor", "Vulnerabilities"
        ]

        fig1 = px.bar(
            vendor_counts,
            x="Vulnerabilities",
            y="Vendor",
            orientation="h",
            color="Vulnerabilities",
            color_continuous_scale=[
                "#713B55", "#FFB6CF"
            ],
            template="plotly_dark"
        )

        fig1.update_layout(
            yaxis={"categoryorder": "total ascending"},
            paper_bgcolor="#160D12",
            plot_bgcolor="#160D12"
        )

        st.plotly_chart(fig1, use_container_width=True)

        st.divider()

        # Top 10 Products
        st.subheader("Top 10 Affected Products")

        product_counts = (
            df["product"]
            .value_counts()
            .head(10)
            .reset_index()
        )

        product_counts.columns = [
            "Product", "Vulnerabilities"
        ]

        fig2 = px.bar(
            product_counts,
            x="Product",
            y="Vulnerabilities",
            color="Vulnerabilities",
            color_continuous_scale=[
                "#713B55", "#FFB6CF"
            ],
            template="plotly_dark"
        )

        fig2.update_layout(
            paper_bgcolor="#160D12",
            plot_bgcolor="#160D12",
            xaxis_tickangle=-35
        )

        st.plotly_chart(fig2, use_container_width=True)

        st.divider()

        # Yearly Vulnerability Trend
        st.subheader("Vulnerabilities Added by Year")

        yearly_counts = (
            df.groupby("yearAdded")
            .size()
            .reset_index(name="Vulnerabilities")
        )

        fig3 = px.line(
            yearly_counts,
            x="yearAdded",
            y="Vulnerabilities",
            markers=True,
            template="plotly_dark"
        )

        fig3.update_traces(
            line_color="#FFB6CF",
            marker_color="#FFB6CF"
        )

        fig3.update_layout(
            paper_bgcolor="#160D12",
            plot_bgcolor="#160D12"
        )

        st.plotly_chart(fig3, use_container_width=True)

        st.divider()

        # Top CWE Categories
        st.subheader("Most Common Vulnerability Types (CWE)")

        cwe_data = df.copy()

        cwe_data["cwes"] = cwe_data["cwes"].apply(
            parse_cwe
        )

        cwe_data = (
            cwe_data
            .explode("cwes")
            .dropna(subset=["cwes"])
        )

        cwe_counts = (
            cwe_data["cwes"]
            .value_counts()
            .head(10)
            .reset_index()
        )

        cwe_counts.columns = ["CWE", "Occurrences"]

        fig4 = px.bar(
            cwe_counts,
            x="CWE",
            y="Occurrences",
            color="Occurrences",
            color_continuous_scale=[
                "#713B55", "#FFB6CF"
            ],
            template="plotly_dark"
        )

        fig4.update_layout(
            paper_bgcolor="#160D12",
            plot_bgcolor="#160D12"
        )

        st.plotly_chart(fig4, use_container_width=True)

    else:
        st.warning("No records match the selected filters.")


# =====================================================
# 3. RANSOMWARE INTELLIGENCE PAGE
# =====================================================

elif page == "Ransomware Intelligence":

    st.title("🔐 Ransomware Intelligence")

    st.write(
        "Analyze vulnerabilities associated with "
        "known ransomware campaigns."
    )

    st.divider()

    if not df.empty:

        # Ransomware Classification
        st.subheader("Ransomware Classification")

        ransomware_counts = (
            df["knownRansomwareCampaignUse"]
            .value_counts()
            .reset_index()
        )

        ransomware_counts.columns = [
            "Classification", "Count"
        ]

        col1, col2 = st.columns(2)

        with col1:

            fig1 = px.pie(
                ransomware_counts,
                names="Classification",
                values="Count",
                hole=0.55,
                color_discrete_sequence=[
                    "#FFB6CF", "#713B55"
                ],
                template="plotly_dark"
            )

            fig1.update_layout(
                paper_bgcolor="#160D12"
            )

            st.plotly_chart(
                fig1,
                use_container_width=True
            )

        with col2:

            known_count = (
                df["knownRansomwareCampaignUse"] == "Known"
            ).sum()

            unknown_count = (
                df["knownRansomwareCampaignUse"] == "Unknown"
            ).sum()

            st.metric("Known Ransomware", known_count)

            st.metric(
                "Unknown Classification",
                unknown_count
            )

        st.divider()

        # Top CWE Types
        st.subheader(
            "Top 10 CWE Types Associated with Known Ransomware"
        )

        ransomware_cwe_data = df[
            df["knownRansomwareCampaignUse"] == "Known"
        ].copy()

        ransomware_cwe_data["cwes"] = (
            ransomware_cwe_data["cwes"].apply(parse_cwe)
        )

        ransomware_cwe_data = (
            ransomware_cwe_data
            .explode("cwes")
            .dropna(subset=["cwes"])
        )

        ransomware_cwe_counts = (
            ransomware_cwe_data["cwes"]
            .value_counts()
            .head(10)
            .reset_index()
        )

        ransomware_cwe_counts.columns = [
            "CWE", "Occurrences"
        ]

        if not ransomware_cwe_counts.empty:

            fig2 = px.bar(
                ransomware_cwe_counts,
                x="CWE",
                y="Occurrences",
                color="Occurrences",
                color_continuous_scale=[
                    "#713B55", "#FFB6CF"
                ],
                template="plotly_dark"
            )

            fig2.update_layout(
                paper_bgcolor="#160D12",
                plot_bgcolor="#160D12"
            )

            st.plotly_chart(
                fig2,
                use_container_width=True
            )

        else:
            st.info("No CWE data available for these records.")

        st.divider()

        # Year-wise Ransomware Trend
        st.subheader("Year-wise Ransomware Classification")

        yearly_ransomware = (
            df.groupby(
                ["yearAdded", "knownRansomwareCampaignUse"]
            )
            .size()
            .reset_index(name="Vulnerabilities")
        )

        fig3 = px.bar(
            yearly_ransomware,
            x="yearAdded",
            y="Vulnerabilities",
            color="knownRansomwareCampaignUse",
            barmode="group",
            color_discrete_sequence=[
                "#FFB6CF", "#713B55"
            ],
            template="plotly_dark"
        )

        fig3.update_layout(
            paper_bgcolor="#160D12",
            plot_bgcolor="#160D12"
        )

        st.plotly_chart(
            fig3,
            use_container_width=True
        )

        st.divider()

        # Vendor Comparison
        st.subheader("Vendor-wise Ransomware Association")

        vendor_ransomware = (
            df.groupby("vendorProject")
            .agg(
                total_vulnerabilities=("cveID", "count"),
                ransomware_known=(
                    "knownRansomwareCampaignUse",
                    lambda x: (x == "Known").sum()
                )
            )
            .reset_index()
        )

        vendor_ransomware = vendor_ransomware[
            vendor_ransomware["total_vulnerabilities"] >= 10
        ].copy()

        vendor_ransomware["Ransomware Percentage"] = (
            vendor_ransomware["ransomware_known"]
            / vendor_ransomware["total_vulnerabilities"]
        ) * 100

        vendor_ransomware = (
            vendor_ransomware
            .sort_values(
                "Ransomware Percentage",
                ascending=False
            )
            .head(10)
        )

        if not vendor_ransomware.empty:

            fig4 = px.bar(
                vendor_ransomware,
                x="vendorProject",
                y="Ransomware Percentage",
                hover_data=[
                    "total_vulnerabilities",
                    "ransomware_known"
                ],
                color="Ransomware Percentage",
                color_continuous_scale=[
                    "#713B55", "#FFB6CF"
                ],
                template="plotly_dark"
            )

            fig4.update_layout(
                paper_bgcolor="#160D12",
                plot_bgcolor="#160D12",
                xaxis_tickangle=-35
            )

            st.plotly_chart(
                fig4,
                use_container_width=True
            )

        else:
            st.info(
                "Not enough vendor records for this comparison."
            )

        st.caption(
            "Vendor comparison includes vendors with at least "
            "10 listed vulnerabilities. Percentages are not "
            "attack probabilities."
        )

    else:
        st.warning("No records match the selected filters.")


# =====================================================
# 4. REMEDIATION INTELLIGENCE PAGE
# =====================================================

elif page == "Remediation Intelligence":

    st.title("🛠️ Remediation Intelligence")

    st.write(
        "Explore remediation timelines, required actions "
        "and end-of-life products."
    )

    st.divider()

    if not df.empty:

        # Remediation Statistics
        st.subheader("Remediation Timeline Statistics")

        remediation = df["remediationDays"].dropna()

        if not remediation.empty:

            col1, col2, col3, col4 = st.columns(4)

            col1.metric(
                "Average Days",
                f"{remediation.mean():.1f}"
            )

            col2.metric(
                "Median Days",
                f"{remediation.median():.0f}"
            )

            col3.metric(
                "Minimum Days",
                f"{remediation.min():.0f}"
            )

            col4.metric(
                "Maximum Days",
                f"{remediation.max():.0f}"
            )

            st.divider()

            # Remediation Days Distribution
            st.subheader("Remediation Days Distribution")

            fig1 = px.histogram(
                df,
                x="remediationDays",
                nbins=30,
                color_discrete_sequence=["#FFB6CF"],
                template="plotly_dark"
            )

            fig1.update_layout(
                paper_bgcolor="#160D12",
                plot_bgcolor="#160D12",
                xaxis_title="Remediation Interval (Days)",
                yaxis_title="Number of Vulnerabilities"
            )

            st.plotly_chart(
                fig1,
                use_container_width=True
            )

        else:
            st.info("No remediation timeline data available.")

        st.divider()

        # Required Action Categories
        st.subheader("Required Action Categories")

        action_counts = (
            df["actionCategory"]
            .value_counts()
            .reset_index()
        )

        action_counts.columns = [
            "Action Category", "Count"
        ]

        if not action_counts.empty:

            fig2 = px.bar(
                action_counts,
                x="Action Category",
                y="Count",
                color="Count",
                color_continuous_scale=[
                    "#713B55", "#FFB6CF"
                ],
                template="plotly_dark"
            )

            fig2.update_layout(
                paper_bgcolor="#160D12",
                plot_bgcolor="#160D12",
                xaxis_tickangle=-25
            )

            st.plotly_chart(
                fig2,
                use_container_width=True
            )

        st.divider()

        # End-of-Life Product Vendors
        st.subheader("Top Vendors with End-of-Life Products")

        eol_data = df[
            df["actionCategory"] == "End-of-Life Product"
        ]

        eol_vendors = (
            eol_data["vendorProject"]
            .value_counts()
            .head(10)
            .reset_index()
        )

        eol_vendors.columns = [
            "Vendor", "Vulnerabilities"
        ]

        if not eol_vendors.empty:

            fig3 = px.bar(
                eol_vendors,
                x="Vulnerabilities",
                y="Vendor",
                orientation="h",
                color="Vulnerabilities",
                color_continuous_scale=[
                    "#713B55", "#FFB6CF"
                ],
                template="plotly_dark"
            )

            fig3.update_layout(
                paper_bgcolor="#160D12",
                plot_bgcolor="#160D12",
                yaxis={
                    "categoryorder": "total ascending"
                }
            )

            st.plotly_chart(
                fig3,
                use_container_width=True
            )

        else:
            st.info(
                "No end-of-life product records match these filters."
            )

        st.divider()

        st.caption(
            "Remediation days represent the interval between "
            "the CISA catalog addition date and the required "
            "due date. They do not represent the actual time "
            "taken to patch a vulnerability."
        )

    else:
        st.warning("No records match the selected filters.")
