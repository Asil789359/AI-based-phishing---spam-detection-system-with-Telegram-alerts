import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from datetime import datetime, timedelta
import json
import sys
import os

# Add src directory to path
sys.path.append(os.path.join(os.path.dirname(__file__), 'src'))

from database import DatabaseManager
from config import Config

# Set page config
st.set_page_config(
    page_title="Phishing Detection Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom CSS
st.markdown("""
<style>
    .metric-card {
        background-color: #f0f2f6;
        padding: 1rem;
        border-radius: 0.5rem;
        border-left: 4px solid #1f77b4;
    }
    .high-risk {
        border-left-color: #ff4b4b;
    }
    .medium-risk {
        border-left-color: #ffa500;
    }
    .low-risk {
        border-left-color: #00cc00;
    }
</style>
""", unsafe_allow_html=True)

@st.cache_data(ttl=300)  # Cache for 5 minutes
def load_statistics(days=7):
    """Load statistics from database"""
    db = DatabaseManager()
    return db.get_statistics(days=days)

@st.cache_data(ttl=300)
def load_recent_emails(limit=100, email_type=None):
    """Load recent emails from database"""
    db = DatabaseManager()
    return db.get_recent_emails(limit=limit, email_type=email_type)

@st.cache_data(ttl=300)
def load_recent_alerts(limit=50):
    """Load recent alerts from database"""
    db = DatabaseManager()
    return db.get_recent_alerts(limit=limit)

def create_metric_card(title, value, delta=None, color="blue"):
    """Create a metric card with custom styling"""
    delta_html = f"<span style='color: {'green' if delta > 0 else 'red'}'>{'↑' if delta > 0 else '↓'} {abs(delta)}</span>" if delta is not None else ""
    
    st.markdown(f"""
    <div class="metric-card" style="border-left-color: {color}">
        <h3 style="margin: 0; color: #666;">{title}</h3>
        <p style="font-size: 2rem; margin: 0.5rem 0; font-weight: bold;">{value}</p>
        <p style="margin: 0;">{delta_html}</p>
    </div>
    """, unsafe_allow_html=True)

def create_risk_distribution_chart(stats):
    """Create risk distribution pie chart"""
    if not stats or stats.get('total_emails', 0) == 0:
        return None
    
    data = {
        'Email Type': ['Legitimate', 'Spam', 'Phishing'],
        'Count': [
            stats.get('legitimate_count', 0),
            stats.get('spam_count', 0),
            stats.get('phishing_count', 0)
        ],
        'Color': ['#00cc00', '#ffa500', '#ff4b4b']
    }
    
    df = pd.DataFrame(data)
    
    fig = px.pie(
        df, 
        values='Count', 
        names='Email Type',
        color='Email Type',
        color_discrete_map={
            'Legitimate': '#00cc00',
            'Spam': '#ffa500', 
            'Phishing': '#ff4b4b'
        },
        title="Email Distribution"
    )
    
    fig.update_traces(textposition='inside', textinfo='percent+label')
    fig.update_layout(showlegend=True)
    
    return fig

def create_timeline_chart(daily_stats):
    """Create timeline chart for email analysis"""
    if not daily_stats:
        return None
    
    df = pd.DataFrame(daily_stats)
    df['date'] = pd.to_datetime(df['date'])
    
    fig = go.Figure()
    
    # Add traces for each email type
    fig.add_trace(go.Scatter(
        x=df['date'],
        y=df['phishing'],
        mode='lines+markers',
        name='Phishing',
        line=dict(color='#ff4b4b', width=2)
    ))
    
    fig.add_trace(go.Scatter(
        x=df['date'],
        y=df['spam'],
        mode='lines+markers',
        name='Spam',
        line=dict(color='#ffa500', width=2)
    ))
    
    fig.add_trace(go.Scatter(
        x=df['date'],
        y=df['legitimate'],
        mode='lines+markers',
        name='Legitimate',
        line=dict(color='#00cc00', width=2)
    ))
    
    fig.update_layout(
        title="Email Analysis Timeline",
        xaxis_title="Date",
        yaxis_title="Number of Emails",
        hovermode='x unified'
    )
    
    return fig

def create_top_senders_chart(top_senders):
    """Create bar chart for top senders"""
    if not top_senders:
        return None
    
    df = pd.DataFrame(top_senders[:10])  # Top 10 senders
    
    fig = px.bar(
        df,
        x='count',
        y='sender',
        orientation='h',
        title="Top Email Senders"
    )
    
    fig.update_layout(yaxis={'categoryorder': 'total ascending'})
    
    return fig

def format_email_details(email_data):
    """Format email data for display"""
    try:
        if isinstance(email_data, str):
            email_dict = json.loads(email_data)
        else:
            email_dict = email_data
        
        return f"""
        **From:** {email_dict.get('sender', 'N/A')}
        **Subject:** {email_dict.get('subject', 'N/A')}
        **Date:** {email_dict.get('date', 'N/A')}
        **Body Preview:** {email_dict.get('body', '')[:200]}...
        """
    except:
        return "Error parsing email data"

def main():
    st.title("🛡️ Phishing Detection Dashboard")
    st.markdown("Real-time monitoring and analysis of phishing and spam detection")
    
    # Sidebar
    st.sidebar.title("Dashboard Controls")
    
    # Time range selector
    time_range = st.sidebar.selectbox(
        "Select Time Range",
        ["Last 24 hours", "Last 7 days", "Last 30 days"],
        index=1
    )
    
    days_map = {
        "Last 24 hours": 1,
        "Last 7 days": 7,
        "Last 30 days": 30
    }
    selected_days = days_map[time_range]
    
    # Refresh button
    if st.sidebar.button("🔄 Refresh Data"):
        st.cache_data.clear()
        st.rerun()
    
    # Load data
    with st.spinner("Loading data..."):
        stats = load_statistics(days=selected_days)
        recent_emails = load_recent_emails(limit=50)
        recent_alerts = load_recent_alerts(limit=20)
    
    # Main dashboard
    if not stats or stats.get('total_emails', 0) == 0:
        st.warning("No data available. Make sure the detection system is running.")
        return
    
    # Key Metrics
    st.subheader("📊 Key Metrics")
    
    col1, col2, col3, col4 = st.columns(4)
    
    with col1:
        create_metric_card(
            "Total Emails",
            f"{stats.get('total_emails', 0):,}",
            color="blue"
        )
    
    with col2:
        create_metric_card(
            "Phishing Detected",
            f"{stats.get('phishing_count', 0):,}",
            color="#ff4b4b"
        )
    
    with col3:
        create_metric_card(
            "Spam Detected",
            f"{stats.get('spam_count', 0):,}",
            color="#ffa500"
        )
    
    with col4:
        detection_rate = stats.get('detection_rate', 0) * 100
        create_metric_card(
            "Detection Rate",
            f"{detection_rate:.1f}%",
            color="blue"
        )
    
    # Charts
    st.subheader("📈 Analytics")
    
    col1, col2 = st.columns(2)
    
    with col1:
        # Risk distribution
        fig_pie = create_risk_distribution_chart(stats)
        if fig_pie:
            st.plotly_chart(fig_pie, use_container_width=True)
    
    with col2:
        # Timeline chart
        daily_stats = stats.get('daily_breakdown', [])
        fig_timeline = create_timeline_chart(daily_stats)
        if fig_timeline:
            st.plotly_chart(fig_timeline, use_container_width=True)
    
    # Top senders
    if stats.get('top_senders'):
        st.subheader("👥 Top Email Senders")
        fig_senders = create_top_senders_chart(stats['top_senders'])
        if fig_senders:
            st.plotly_chart(fig_senders, use_container_width=True)
    
    # Recent emails
    st.subheader("📧 Recent Email Analysis")
    
    # Email type filter
    email_types = ["All", "PHISHING", "SPAM", "LEGITIMATE"]
    selected_type = st.selectbox("Filter by type", email_types)
    
    if selected_type == "All":
        filtered_emails = recent_emails
    else:
        filtered_emails = [email for email in recent_emails if email.get('email_type') == selected_type]
    
    if filtered_emails:
        for email in filtered_emails[:10]:  # Show last 10
            risk_level = email.get('risk_level', 'UNKNOWN')
            risk_color = {
                'HIGH': 'red',
                'MEDIUM': 'orange',
                'LOW': 'green'
            }.get(risk_level, 'gray')
            
            with st.expander(f"📧 {email.get('subject', 'No Subject')} - {risk_level}"):
                col1, col2 = st.columns(2)
                
                with col1:
                    st.markdown(f"**From:** {email.get('sender', 'N/A')}")
                    st.markdown(f"**Type:** {email.get('email_type', 'N/A')}")
                    st.markdown(f"**Risk Score:** {email.get('risk_score', 0):.1f}")
                    st.markdown(f"**ML Confidence:** {email.get('ml_confidence', 0):.2f}")
                
                with col2:
                    st.markdown(f"**Processing Time:** {email.get('processing_time', 0):.3f}s")
                    st.markdown(f"**Timestamp:** {email.get('timestamp', 'N/A')}")
                
                # Email details
                email_data = format_email_details(email.get('email_data', '{}'))
                st.markdown(email_data)
    else:
        st.info("No emails found for the selected criteria.")
    
    # Recent alerts
    if recent_alerts:
        st.subheader("🚨 Recent Alerts")
        
        for alert in recent_alerts[:10]:
            alert_type = alert.get('alert_type', 'UNKNOWN')
            timestamp = alert.get('timestamp', 'N/A')
            message = alert.get('message', '')
            sent = alert.get('sent_successfully', False)
            
            status_icon = "✅" if sent else "❌"
            
            with st.expander(f"{status_icon} {alert_type} - {timestamp}"):
                st.markdown(f"**Message:** {message}")
                if alert.get('sender'):
                    st.markdown(f"**Email From:** {alert['sender']}")
                if alert.get('subject'):
                    st.markdown(f"**Subject:** {alert['subject']}")
    
    # System status
    st.subheader("⚙️ System Status")
    
    col1, col2, col3 = st.columns(3)
    
    with col1:
        avg_processing_time = stats.get('avg_processing_time', 0)
        st.metric("Avg Processing Time", f"{avg_processing_time:.3f}s")
    
    with col2:
        phishing_rate = stats.get('phishing_rate', 0) * 100
        st.metric("Phishing Rate", f"{phishing_rate:.1f}%")
    
    with col3:
        legitimate_count = stats.get('legitimate_count', 0)
        st.metric("Legitimate Emails", f"{legitimate_count:,}")

if __name__ == "__main__":
    main()
