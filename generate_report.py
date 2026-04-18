#!/usr/bin/env python3
"""
ThreatIntelBot - PDF Report Generator
Creates professional threat intelligence reports
"""

import sqlite3
from datetime import datetime
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter, A4
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer, Image, PageBreak
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.lib.enums import TA_CENTER, TA_LEFT
import matplotlib.pyplot as plt
import os
from io import BytesIO

class ThreatReportGenerator:
    def __init__(self, db_path='threat_intel.db'):
        self.db_path = db_path
        self.styles = getSampleStyleSheet()
        self.create_custom_styles()
    
    def create_custom_styles(self):
        """Create custom styles for the report"""
        self.styles.add(ParagraphStyle(
            name='ReportTitle',
            parent=self.styles['Heading1'],
            fontSize=24,
            textColor=colors.HexColor('#2c3e50'),
            alignment=TA_CENTER,
            spaceAfter=30
        ))
        
        self.styles.add(ParagraphStyle(
            name='SectionTitle',
            parent=self.styles['Heading2'],
            fontSize=16,
            textColor=colors.HexColor('#3498db'),
            spaceBefore=20,
            spaceAfter=12
        ))
        
        self.styles.add(ParagraphStyle(
            name='SubSection',
            parent=self.styles['Heading3'],
            fontSize=14,
            textColor=colors.HexColor('#7f8c8d'),
            spaceBefore=10,
            spaceAfter=6
        ))
        
        self.styles.add(ParagraphStyle(
            name='CriticalText',
            parent=self.styles['Normal'],
            textColor=colors.HexColor('#e74c3c'),
            fontSize=10
        ))
        
        self.styles.add(ParagraphStyle(
            name='HighText',
            parent=self.styles['Normal'],
            textColor=colors.HexColor('#e67e22'),
            fontSize=10
        ))
        
        self.styles.add(ParagraphStyle(
            name='MediumText',
            parent=self.styles['Normal'],
            textColor=colors.HexColor('#f1c40f'),
            fontSize=10
        ))
    
    def get_database_stats(self):
        """Get statistics from database"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Get counts by severity
        cursor.execute('''
            SELECT severity, COUNT(*) FROM indicators 
            GROUP BY severity
        ''')
        severity_counts = dict(cursor.fetchall())
        
        # Get counts by type
        cursor.execute('''
            SELECT type, COUNT(*) FROM indicators 
            GROUP BY type
        ''')
        type_counts = dict(cursor.fetchall())
        
        # Get counts by source
        cursor.execute('''
            SELECT source, COUNT(*) FROM indicators 
            GROUP BY source 
            ORDER BY COUNT(*) DESC
        ''')
        source_counts = cursor.fetchall()
        
        # Get total count
        cursor.execute('SELECT COUNT(*) FROM indicators')
        total = cursor.fetchone()[0]
        
        # Get recent critical threats
        cursor.execute('''
            SELECT type, value, confidence, source, last_seen 
            FROM indicators 
            WHERE severity = 'critical'
            ORDER BY last_seen DESC
            LIMIT 10
        ''')
        critical_threats = cursor.fetchall()
        
        # Get recent high threats
        cursor.execute('''
            SELECT type, value, confidence, source, last_seen 
            FROM indicators 
            WHERE severity = 'high'
            ORDER BY last_seen DESC
            LIMIT 10
        ''')
        high_threats = cursor.fetchall()
        
        # Get top malicious IPs
        cursor.execute('''
            SELECT value, confidence, source 
            FROM indicators 
            WHERE type = 'ip' 
            ORDER BY confidence DESC 
            LIMIT 10
        ''')
        top_ips = cursor.fetchall()
        
        # Get top malicious domains
        cursor.execute('''
            SELECT value, confidence, source 
            FROM indicators 
            WHERE type = 'domain' 
            ORDER BY confidence DESC 
            LIMIT 10
        ''')
        top_domains = cursor.fetchall()
        
        # Get top malicious URLs
        cursor.execute('''
            SELECT value, confidence, source 
            FROM indicators 
            WHERE type = 'url' 
            ORDER BY confidence DESC 
            LIMIT 10
        ''')
        top_urls = cursor.fetchall()
        
        conn.close()
        
        return {
            'total': total,
            'severity_counts': severity_counts,
            'type_counts': type_counts,
            'source_counts': source_counts,
            'critical_threats': critical_threats,
            'high_threats': high_threats,
            'top_ips': top_ips,
            'top_domains': top_domains,
            'top_urls': top_urls,
            'generated_date': datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        }
    
    def create_severity_chart(self, severity_counts):
        """Create pie chart for severity distribution"""
        fig, ax = plt.subplots(figsize=(8, 6))
        
        severities = ['critical', 'high', 'medium', 'low']
        counts = [severity_counts.get(s, 0) for s in severities]
        colors = ['#e74c3c', '#e67e22', '#f1c40f', '#2ecc71']
        
        # Filter out zero values
        data = [(s, c) for s, c in zip(severities, counts) if c > 0]
        if not data:
            return None
            
        labels, values = zip(*data)
        colors_used = [colors[severities.index(l)] for l in labels]
        
        wedges, texts, autotexts = ax.pie(values, labels=labels, autopct='%1.1f%%',
                                          colors=colors_used, startangle=90)
        
        ax.set_title('Threat Severity Distribution', fontsize=14, fontweight='bold')
        
        # Save to bytes
        img_buffer = BytesIO()
        plt.savefig(img_buffer, format='png', dpi=150, bbox_inches='tight')
        img_buffer.seek(0)
        plt.close()
        
        return img_buffer
    
    def create_type_chart(self, type_counts):
        """Create bar chart for threat types"""
        fig, ax = plt.subplots(figsize=(8, 5))
        
        types = list(type_counts.keys())
        counts = list(type_counts.values())
        
        colors = ['#3498db', '#9b59b6', '#1abc9c', '#e67e22', '#e74c3c']
        
        bars = ax.bar(types, counts, color=colors[:len(types)])
        ax.set_xlabel('Threat Type')
        ax.set_ylabel('Count')
        ax.set_title('Threat Types Distribution', fontsize=14, fontweight='bold')
        
        # Add value labels on bars
        for bar, count in zip(bars, counts):
            height = bar.get_height()
            ax.text(bar.get_x() + bar.get_width()/2., height,
                    f'{count}', ha='center', va='bottom')
        
        # Save to bytes
        img_buffer = BytesIO()
        plt.savefig(img_buffer, format='png', dpi=150, bbox_inches='tight')
        img_buffer.seek(0)
        plt.close()
        
        return img_buffer
    
    def create_source_chart(self, source_counts):
        """Create bar chart for threat sources"""
        fig, ax = plt.subplots(figsize=(10, 6))
        
        sources = [s[0] for s in source_counts[:8]]
        counts = [s[1] for s in source_counts[:8]]
        
        colors = plt.cm.viridis(range(len(sources)))
        
        bars = ax.barh(sources, counts, color=colors)
        ax.set_xlabel('Number of Threats')
        ax.set_title('Top Threat Sources', fontsize=14, fontweight='bold')
        
        # Add value labels
        for bar, count in zip(bars, counts):
            width = bar.get_width()
            ax.text(width, bar.get_y() + bar.get_height()/2.,
                    f'{count}', ha='left', va='center')
        
        # Save to bytes
        img_buffer = BytesIO()
        plt.savefig(img_buffer, format='png', dpi=150, bbox_inches='tight')
        img_buffer.seek(0)
        plt.close()
        
        return img_buffer
    
    def create_table(self, data, columns):
        """Create a table from data"""
        table_data = [columns]
        for row in data:
            table_data.append(row)
        
        table = Table(table_data, repeatRows=1)
        table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#3498db')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 10),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
            ('GRID', (0, 0), (-1, -1), 1, colors.grey),
            ('FONTSIZE', (0, 1), (-1, -1), 8),
        ]))
        
        return table
    
    def generate_report(self, filename=None):
        """Generate PDF report"""
        if not filename:
            filename = f'threat_report_{datetime.now().strftime("%Y%m%d_%H%M%S")}.pdf'
        
        # Get data
        stats = self.get_database_stats()
        
        # Create document
        doc = SimpleDocTemplate(filename, pagesize=letter,
                               rightMargin=72, leftMargin=72,
                               topMargin=72, bottomMargin=72)
        
        story = []
        
        # Title
        title = Paragraph("Threat Intelligence Report", self.styles['ReportTitle'])
        story.append(title)
        
        # Subtitle
        subtitle = Paragraph(f"Generated: {stats['generated_date']}", self.styles['Normal'])
        story.append(subtitle)
        story.append(Spacer(1, 0.25*inch))
        
        # Executive Summary
        story.append(Paragraph("Executive Summary", self.styles['SectionTitle']))
        summary_text = f"""
        This report provides an overview of threat intelligence collected by ThreatIntelBot. 
        Total threats detected: <b>{stats['total']}</b>. 
        Critical threats: <b>{stats['severity_counts'].get('critical', 0)}</b>, 
        High threats: <b>{stats['severity_counts'].get('high', 0)}</b>.
        """
        story.append(Paragraph(summary_text, self.styles['Normal']))
        story.append(Spacer(1, 0.2*inch))
        
        # Statistics Charts
        story.append(Paragraph("Threat Statistics", self.styles['SectionTitle']))
        
        # Severity chart
        if stats['severity_counts']:
            severity_chart = self.create_severity_chart(stats['severity_counts'])
            if severity_chart:
                img = Image(severity_chart, width=4*inch, height=3*inch)
                story.append(img)
        
        story.append(Spacer(1, 0.2*inch))
        
        # Type chart
        if stats['type_counts']:
            type_chart = self.create_type_chart(stats['type_counts'])
            if type_chart:
                img = Image(type_chart, width=4*inch, height=3*inch)
                story.append(img)
        
        story.append(Spacer(1, 0.2*inch))
        
        # Source chart
        if stats['source_counts']:
            source_chart = self.create_source_chart(stats['source_counts'])
            if source_chart:
                img = Image(source_chart, width=5*inch, height=3*inch)
                story.append(img)
        
        story.append(PageBreak())
        
        # Critical Threats
        if stats['critical_threats']:
            story.append(Paragraph("Critical Threats (Immediate Action Required)", self.styles['SectionTitle']))
            critical_data = []
            for threat in stats['critical_threats']:
                critical_data.append([
                    threat[0].upper(),
                    threat[1][:40],
                    f"{threat[2]}%",
                    threat[3],
                    threat[4][:16]
                ])
            
            critical_table = self.create_table(critical_data, 
                ['Type', 'Indicator', 'Confidence', 'Source', 'Date'])
            story.append(critical_table)
            story.append(Spacer(1, 0.2*inch))
        
        # High Threats
        if stats['high_threats']:
            story.append(Paragraph("High Severity Threats", self.styles['SectionTitle']))
            high_data = []
            for threat in stats['high_threats'][:15]:
                high_data.append([
                    threat[0].upper(),
                    threat[1][:50],
                    f"{threat[2]}%",
                    threat[3],
                    threat[4][:16]
                ])
            
            high_table = self.create_table(high_data, 
                ['Type', 'Indicator', 'Confidence', 'Source', 'Date'])
            story.append(high_table)
            story.append(Spacer(1, 0.2*inch))
        
        story.append(PageBreak())
        
        # Top Malicious IPs
        if stats['top_ips']:
            story.append(Paragraph("Top Malicious IP Addresses", self.styles['SectionTitle']))
            ip_data = []
            for ip in stats['top_ips']:
                ip_data.append([ip[0], f"{ip[1]}%", ip[2]])
            
            ip_table = self.create_table(ip_data, ['IP Address', 'Confidence', 'Source'])
            story.append(ip_table)
            story.append(Spacer(1, 0.2*inch))
        
        # Top Malicious Domains
        if stats['top_domains']:
            story.append(Paragraph("Top Malicious Domains", self.styles['SectionTitle']))
            domain_data = []
            for domain in stats['top_domains']:
                domain_data.append([domain[0], f"{domain[1]}%", domain[2]])
            
            domain_table = self.create_table(domain_data, ['Domain', 'Confidence', 'Source'])
            story.append(domain_table)
            story.append(Spacer(1, 0.2*inch))
        
        # Top Malicious URLs
        if stats['top_urls']:
            story.append(Paragraph("Top Malicious URLs", self.styles['SectionTitle']))
            url_data = []
            for url in stats['top_urls']:
                url_data.append([url[0][:60], f"{url[1]}%", url[2]])
            
            url_table = self.create_table(url_data, ['URL', 'Confidence', 'Source'])
            story.append(url_table)
        
        # Footer
        story.append(Spacer(1, 0.5*inch))
        footer = Paragraph(f"Report generated by ThreatIntelBot - {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", 
                          self.styles['Normal'])
        story.append(footer)
        
        # Build PDF
        doc.build(story)
        print(f"✅ PDF Report generated: {filename}")
        return filename

if __name__ == '__main__':
    generator = ThreatReportGenerator()
    filename = generator.generate_report()
    print(f"\n📄 Report saved as: {filename}")
    print(f"📊 Open the file to view your threat intelligence report")
