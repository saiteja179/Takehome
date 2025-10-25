import pandas as pd
import numpy as np
from datetime import datetime, timedelta
import matplotlib.pyplot as plt
import seaborn as sns
from scipy import stats
from sklearn.preprocessing import StandardScaler
from sklearn.decomposition import PCA
from sklearn.cluster import KMeans, DBSCAN
import logging
import json
import os
from typing import Dict, List, Tuple, Optional

# Setup logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class HistoricalAnalyzer:
    """Analyze historical patterns in DDoS attacks"""
    
    def __init__(self, data_dir: str = "data/", output_dir: str = "reports/historical/"):
        """Initialize historical analyzer"""
        self.data_dir = data_dir
        self.output_dir = output_dir
        os.makedirs(output_dir, exist_ok=True)
        
        self.data = None
        self.attack_timeline = None
        self.patterns = {}
        
        logger.info("Historical Analyzer initialized")
    
    def load_historical_data(self, files: Optional[List[str]] = None) -> pd.DataFrame:
        """Load multiple historical data files"""
        if files is None:
            files = [f for f in os.listdir(self.data_dir) if f.endswith('.csv')]
        
        dfs = []
        for file in files:
            filepath = os.path.join(self.data_dir, file)
            logger.info(f"Loading {filepath}...")
            df = pd.read_csv(filepath)
            dfs.append(df)
        
        self.data = pd.concat(dfs, ignore_index=True)
        
        # Parse timestamps
        self.data['timestamp'] = pd.to_datetime(self.data['timestamp'], errors='coerce')
        self.data = self.data.dropna(subset=['timestamp'])
        
        # Sort by timestamp
        self.data = self.data.sort_values('timestamp')
        
        logger.info(f"Loaded {len(self.data):,} records from {len(files)} files")
        logger.info(f"Date range: {self.data['timestamp'].min()} to {self.data['timestamp'].max()}")
        
        return self.data
    
    def create_time_series(self, freq: str = 'H') -> pd.DataFrame:
        """Create time series data for analysis"""
        logger.info(f"Creating time series with frequency: {freq}")
        
        # Aggregate by time period
        time_series = self.data.set_index('timestamp').resample(freq).agg({
            'source_ip': 'count',  # Total events
            'packet_size': 'mean',
            'response_time_ms': 'mean',
            'bytes_sent': 'sum',
            'bytes_received': 'sum'
        }).rename(columns={'source_ip': 'event_count'})
        
        # Add attack-specific metrics
        if 'is_attack' in self.data.columns:
            attack_series = self.data[self.data['is_attack'] == True].set_index('timestamp').resample(freq).agg({
                'source_ip': 'count'
            }).rename(columns={'source_ip': 'attack_count'})
            
            time_series = time_series.join(attack_series, how='left')
            time_series['attack_count'] = time_series['attack_count'].fillna(0)
            time_series['attack_ratio'] = time_series['attack_count'] / (time_series['event_count'] + 1)
        
        self.time_series = time_series
        return time_series
    
    def detect_trends(self) -> Dict:
        """Detect trends in attack patterns"""
        logger.info("Detecting trends in historical data...")
        
        if self.time_series is None:
            self.create_time_series()
        
        trends = {}
        
        # Overall trend using linear regression
        x = np.arange(len(self.time_series))
        y = self.time_series['event_count'].values
        
        slope, intercept, r_value, p_value, std_err = stats.linregress(x, y)
        
        trends['overall'] = {
            'slope': slope,
            'r_squared': r_value**2,
            'p_value': p_value,
            'trend_direction': 'increasing' if slope > 0 else 'decreasing',
            'significant': p_value < 0.05
        }
        
        logger.info(f"Overall trend: {trends['overall']['trend_direction']} "
                   f"(slope: {slope:.2f}, R²: {r_value**2:.3f})")
        
        # Seasonal decomposition
        if len(self.time_series) > 48:  # Need enough data for seasonal decomposition
            from statsmodels.tsa.seasonal import seasonal_decompose
            
            decomposition = seasonal_decompose(
                self.time_series['event_count'], 
                model='additive', 
                period=24  # Daily seasonality for hourly data
            )
            
            trends['seasonal'] = {
                'seasonal_strength': float(np.std(decomposition.seasonal) / np.std(decomposition.observed)),
                'trend_strength': float(np.std(decomposition.trend.dropna()) / np.std(decomposition.observed)),
                'residual_strength': float(np.std(decomposition.resid.dropna()) / np.std(decomposition.observed))
            }
            
            logger.info(f"Seasonal strength: {trends['seasonal']['seasonal_strength']:.3f}")
        
        # Attack type trends
        if 'attack_type' in self.data.columns:
            attack_trends = {}
            for attack_type in self.data['attack_type'].unique():
                if attack_type and attack_type != 'normal':
                    attack_data = self.data[self.data['attack_type'] == attack_type]
                    attack_ts = attack_data.set_index('timestamp').resample('H').size()
                    
                    if len(attack_ts) > 10:
                        x_attack = np.arange(len(attack_ts))
                        y_attack = attack_ts.values
                        
                        slope_attack, _, r_attack, p_attack, _ = stats.linregress(x_attack, y_attack)
                        
                        attack_trends[attack_type] = {
                            'slope': slope_attack,
                            'r_squared': r_attack**2,
                            'trend': 'increasing' if slope_attack > 0 else 'decreasing',
                            'total_count': len(attack_data)
                        }
            
            trends['attack_types'] = attack_trends
        
        self.patterns['trends'] = trends
        return trends
    
    def identify_patterns(self) -> Dict:
        """Identify recurring patterns in attacks"""
        logger.info("Identifying attack patterns...")
        
        patterns = {}
        
        # Time-based patterns
        self.data['hour'] = self.data['timestamp'].dt.hour
        self.data['day_of_week'] = self.data['timestamp'].dt.dayofweek
        self.data['day_name'] = self.data['timestamp'].dt.day_name()
        
        # Hourly patterns
        hourly_pattern = self.data.groupby('hour').agg({
            'source_ip': 'count',
            'is_attack': 'sum' if 'is_attack' in self.data.columns else lambda x: 0
        }).rename(columns={'source_ip': 'total_events', 'is_attack': 'attack_events'})
        
        patterns['hourly'] = hourly_pattern.to_dict('index')
        
        # Daily patterns
        daily_pattern = self.data.groupby('day_name').agg({
            'source_ip': 'count',
            'is_attack': 'sum' if 'is_attack' in self.data.columns else lambda x: 0
        }).rename(columns={'source_ip': 'total_events', 'is_attack': 'attack_events'})
        
        patterns['daily'] = daily_pattern.to_dict('index')
        
        # Attack sequence patterns
        if 'attack_type' in self.data.columns:
            attack_sequences = []
            current_sequence = []
            last_timestamp = None
            
            for _, row in self.data[self.data['is_attack'] == True].iterrows():
                if last_timestamp and (row['timestamp'] - last_timestamp).seconds > 300:  # 5 min gap
                    if len(current_sequence) > 1:
                        attack_sequences.append(current_sequence)
                    current_sequence = []
                
                current_sequence.append(row['attack_type'])
                last_timestamp = row['timestamp']
            
            # Find common sequences
            from collections import Counter
            sequence_counter = Counter([tuple(seq) for seq in attack_sequences if len(seq) > 2])
            patterns['common_sequences'] = dict(sequence_counter.most_common(10))
        
        # IP behavior patterns
        ip_patterns = self.data.groupby('source_ip').agg({
            'dest_port': 'nunique',
            'dest_ip': 'nunique',
            'packet_size': ['mean', 'std'],
            'response_time_ms': 'mean'
        })
        
        ip_patterns.columns = ['_'.join(col).strip() for col in ip_patterns.columns.values]
        
        # Cluster IPs based on behavior
        scaler = StandardScaler()
        ip_features = scaler.fit_transform(ip_patterns.fillna(0))
        
        # Use KMeans clustering
        kmeans = KMeans(n_clusters=5, random_state=42)
        ip_patterns['cluster'] = kmeans.fit_predict(ip_features)
        
        patterns['ip_clusters'] = {
            'n_clusters': 5,
            'cluster_sizes': ip_patterns['cluster'].value_counts().to_dict(),
            'cluster_centers': kmeans.cluster_centers_.tolist()
        }
        
        self.patterns['patterns'] = patterns
        return patterns
    
    def forecast_attacks(self, horizon: int = 24) -> pd.DataFrame:
        """Simple forecasting of future attacks"""
        logger.info(f"Forecasting attacks for next {horizon} periods...")
        
        if self.time_series is None:
            self.create_time_series()
        
        # Simple moving average forecast
        window = min(24, len(self.time_series) // 4)
        ma = self.time_series['event_count'].rolling(window=window).mean()
        
        # Last value + trend
        last_ma = ma.iloc[-1]
        trend = (ma.iloc[-1] - ma.iloc[-window]) / window
        
        # Generate forecast
        forecast_index = pd.date_range(
            start=self.time_series.index[-1] + pd.Timedelta(hours=1),
            periods=horizon,
            freq='H'
        )
        
        forecast_values = []
        for i in range(horizon):
            forecast_values.append(last_ma + trend * i)
        
        forecast = pd.DataFrame({
            'timestamp': forecast_index,
            'forecast': forecast_values,
            'lower_bound': [v * 0.8 for v in forecast_values],
            'upper_bound': [v * 1.2 for v in forecast_values]
        })
        
        self.patterns['forecast'] = forecast
        return forecast
    
    def analyze_attack_evolution(self) -> Dict:
        """Analyze how attacks evolve over time"""
        logger.info("Analyzing attack evolution...")
        
        evolution = {}
        
        if 'attack_type' not in self.data.columns:
            logger.warning("No attack_type column found")
            return evolution
        
        # Group data by time periods
        self.data['date'] = self.data['timestamp'].dt.date
        
        # Attack type distribution over time
        attack_evolution = self.data[self.data['is_attack'] == True].groupby(['date', 'attack_type']).size().unstack(fill_value=0)
        
        evolution['daily_distribution'] = attack_evolution.to_dict('index')
        
        # Attack sophistication over time (using various metrics)
        daily_stats = self.data[self.data['is_attack'] == True].groupby('date').agg({
            'source_ip': 'nunique',  # Unique attackers
            'dest_port': 'nunique',  # Port diversity
            'packet_size': 'std',    # Packet size variation
            'attack_type': 'nunique'  # Attack type diversity
        }).rename(columns={
            'source_ip': 'unique_attackers',
            'dest_port': 'port_diversity',
            'packet_size': 'packet_variation',
            'attack_type': 'attack_diversity'
        })
        
        # Calculate sophistication score
        scaler = StandardScaler()
        sophistication_features = scaler.fit_transform(daily_stats.fillna(0))
        sophistication_score = sophistication_features.mean(axis=1)
        
        daily_stats['sophistication_score'] = sophistication_score
        
        evolution['sophistication'] = daily_stats.to_dict('index')
        
        # Identify attack campaigns
        campaigns = self._identify_campaigns()
        evolution['campaigns'] = campaigns
        
        self.patterns['evolution'] = evolution
        return evolution
    
    def _identify_campaigns(self, time_threshold: int = 3600) -> List[Dict]:
        """Identify coordinated attack campaigns"""
        campaigns = []
        
        if 'is_attack' not in self.data.columns:
            return campaigns
        
        attack_data = self.data[self.data['is_attack'] == True].copy()
        attack_data = attack_data.sort_values('timestamp')
        
        current_campaign = {
            'start': None,
            'end': None,
            'ips': set(),
            'targets': set(),
            'attack_types': set(),
            'event_count': 0
        }
        
        for _, row in attack_data.iterrows():
            if current_campaign['start'] is None:
                current_campaign['start'] = row['timestamp']
                current_campaign['end'] = row['timestamp']
            elif (row['timestamp'] - current_campaign['end']).seconds > time_threshold:
                # End current campaign
                if current_campaign['event_count'] > 100:  # Significant campaign
                    campaigns.append({
                        'start': str(current_campaign['start']),
                        'end': str(current_campaign['end']),
                        'duration_hours': (current_campaign['end'] - current_campaign['start']).total_seconds() / 3600,
                        'unique_attackers': len(current_campaign['ips']),
                        'unique_targets': len(current_campaign['targets']),
                        'attack_types': list(current_campaign['attack_types']),
                        'event_count': current_campaign['event_count']
                    })
                
                # Start new campaign
                current_campaign = {
                    'start': row['timestamp'],
                    'end': row['timestamp'],
                    'ips': {row['source_ip']},
                    'targets': {row['dest_ip']},
                    'attack_types': {row.get('attack_type', 'unknown')},
                    'event_count': 1
                }
            else:
                # Continue current campaign
                current_campaign['end'] = row['timestamp']
                current_campaign['ips'].add(row['source_ip'])
                current_campaign['targets'].add(row['dest_ip'])
                current_campaign['attack_types'].add(row.get('attack_type', 'unknown'))
                current_campaign['event_count'] += 1
        
        return campaigns
    
    def generate_historical_report(self) -> Dict:
        """Generate comprehensive historical analysis report"""
        logger.info("Generating historical analysis report...")
        
        report = {
            'analysis_timestamp': datetime.now().isoformat(),
            'data_summary': {
                'total_records': len(self.data),
                'date_range': {
                    'start': str(self.data['timestamp'].min()),
                    'end': str(self.data['timestamp'].max()),
                    'days': (self.data['timestamp'].max() - self.data['timestamp'].min()).days
                }
            }
        }
        
        # Add all analysis results
        if self.patterns:
            report.update(self.patterns)
        
        # Save report
        report_path = os.path.join(self.output_dir, f'historical_report_{datetime.now():%Y%m%d_%H%M%S}.json')
        with open(report_path, 'w') as f:
            json.dump(report, f, indent=2, default=str)
        
        logger.info(f"Report saved to: {report_path}")
        
        # Generate visualizations
        self.create_historical_visualizations()
        
        return report
    
    def create_historical_visualizations(self):
        """Create visualizations for historical analysis"""
        try:
            fig, axes = plt.subplots(3, 2, figsize=(15, 18))
            
            # 1. Time series plot
            if self.time_series is not None:
                axes[0, 0].plot(self.time_series.index, self.time_series['event_count'], 'b-', alpha=0.7, label='Total Events')
                if 'attack_count' in self.time_series.columns:
                    axes[0, 0].plot(self.time_series.index, self.time_series['attack_count'], 'r-', alpha=0.7, label='Attacks')
                axes[0, 0].set_title('Traffic Timeline')
                axes[0, 0].set_xlabel('Time')
                axes[0, 0].set_ylabel('Event Count')
                axes[0, 0].legend()
                axes[0, 0].grid(True, alpha=0.3)
            
            # 2. Hourly pattern heatmap
            if 'hour' in self.data.columns and 'day_of_week' in self.data.columns:
                hourly_matrix = self.data.pivot_table(
                    values='source_ip', 
                    index='hour', 
                    columns='day_of_week', 
                    aggfunc='count', 
                    fill_value=0
                )
                
                sns.heatmap(hourly_matrix, cmap='YlOrRd', ax=axes[0, 1], cbar_kws={'label': 'Event Count'})
                axes[0, 1].set_title('Weekly Attack Pattern Heatmap')
                axes[0, 1].set_xlabel('Day of Week')
                axes[0, 1].set_ylabel('Hour of Day')
            
            # 3. Attack type evolution
            if 'attack_type' in self.data.columns and 'date' in self.data.columns:
                attack_pivot = self.data[self.data['is_attack'] == True].pivot_table(
                    values='source_ip',
                    index='date',
                    columns='attack_type',
                    aggfunc='count',
                    fill_value=0
                )
                
                for col in attack_pivot.columns[:5]:  # Top 5 attack types
                    axes[1, 0].plot(attack_pivot.index, attack_pivot[col], label=col, alpha=0.7)
                
                axes[1, 0].set_title('Attack Type Evolution')
                axes[1, 0].set_xlabel('Date')
                axes[1, 0].set_ylabel('Attack Count')
                axes[1, 0].legend()
                axes[1, 0].grid(True, alpha=0.3)
            
            # 4. Top attackers over time
            top_attackers = self.data.groupby('source_ip').size().nlargest(10).index
            attacker_timeline = self.data[self.data['source_ip'].isin(top_attackers)].groupby(['date', 'source_ip']).size().unstack(fill_value=0)
            
            for ip in attacker_timeline.columns[:5]:  # Top 5 IPs
                axes[1, 1].plot(attacker_timeline.index, attacker_timeline[ip], label=ip[:15], alpha=0.7)
            
            axes[1, 1].set_title('Top Attacker Activity Timeline')
            axes[1, 1].set_xlabel('Date')
            axes[1, 1].set_ylabel('Events')
            axes[1, 1].legend()
            axes[1, 1].grid(True, alpha=0.3)
            
            # 5. Forecast plot
            if 'forecast' in self.patterns:
                forecast = self.patterns['forecast']
                
                # Plot historical data
                axes[2, 0].plot(self.time_series.index[-48:], self.time_series['event_count'][-48:], 'b-', label='Historical')
                
                # Plot forecast
                axes[2, 0].plot(forecast['timestamp'], forecast['forecast'], 'r--', label='Forecast')
                axes[2, 0].fill_between(forecast['timestamp'], 
                                       forecast['lower_bound'], 
                                       forecast['upper_bound'], 
                                       alpha=0.2, color='red')
                
                axes[2, 0].set_title('Traffic Forecast')
                axes[2, 0].set_xlabel('Time')
                axes[2, 0].set_ylabel('Event Count')
                axes[2, 0].legend()
                axes[2, 0].grid(True, alpha=0.3)
            
            # 6. Campaign timeline
            if 'evolution' in self.patterns and 'campaigns' in self.patterns['evolution']:
                campaigns = self.patterns['evolution']['campaigns']
                
                if campaigns:
                    campaign_data = pd.DataFrame(campaigns)
                    campaign_data['start'] = pd.to_datetime(campaign_data['start'])
                    
                    axes[2, 1].scatter(campaign_data['start'], 
                                     campaign_data['event_count'], 
                                     s=campaign_data['unique_attackers']*10, 
                                     alpha=0.6)
                    
                    axes[2, 1].set_title('Attack Campaigns')
                    axes[2, 1].set_xlabel('Campaign Start Time')
                    axes[2, 1].set_ylabel('Event Count')
                    axes[2, 1].grid(True, alpha=0.3)
            
            plt.suptitle('Historical DDoS Analysis', fontsize=16, fontweight='bold')
            plt.tight_layout()
            
            # Save figure
            viz_path = os.path.join(self.output_dir, f'historical_analysis_{datetime.now():%Y%m%d_%H%M%S}.png')
            plt.savefig(viz_path, dpi=150, bbox_inches='tight')
            plt.close()
            
            logger.info(f"Visualizations saved to: {viz_path}")
            
        except Exception as e:
            logger.warning(f"Could not create visualizations: {e}")
    
    def run_analysis(self, files: Optional[List[str]] = None):
        """Run complete historical analysis"""
        logger.info("\n" + "="*60)
        logger.info("STARTING HISTORICAL ANALYSIS")
        logger.info("="*60)
        
        # Load data
        self.load_historical_data(files)
        
        # Create time series
        self.create_time_series()
        
        # Detect trends
        trends = self.detect_trends()
        
        # Identify patterns
        patterns = self.identify_patterns()
        
        # Analyze evolution
        evolution = self.analyze_attack_evolution()
        
        # Forecast
        forecast = self.forecast_attacks()
        
        # Generate report
        report = self.generate_historical_report()
        
        logger.info("\n" + "="*60)
        logger.info("HISTORICAL ANALYSIS COMPLETED")
        logger.info("="*60)
        
        return report


def main():
    import argparse
    
    parser = argparse.ArgumentParser(description='Historical DDoS Analysis')
    parser.add_argument('--data-dir', default='data/', help='Data directory')
    parser.add_argument('--output-dir', default='reports/historical/', help='Output directory')
    parser.add_argument('--files', nargs='+', help='Specific files to analyze')
    
    args = parser.parse_args()
    
    analyzer = HistoricalAnalyzer(data_dir=args.data_dir, output_dir=args.output_dir)
    report = analyzer.run_analysis(args.files)
    
    logger.info(f"\n✅ Analysis complete! Check {args.output_dir} for results.")


if __name__ == "__main__":
    main()