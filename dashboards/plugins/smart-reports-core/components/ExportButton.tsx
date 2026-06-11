import React, { useState } from 'react';
import { EuiButton, EuiText } from '@elastic/eui';

interface Props {
  templateTitle: string;
  getContainer: () => HTMLElement | null;
}

export const ExportButton: React.FC<Props> = ({ templateTitle, getContainer }) => {
  const [exporting, setExporting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleExport = async () => {
    const container = getContainer();
    if (!container) return;

    setExporting(true);
    setError(null);

    try {
      const html2canvas = (await import('html2canvas')).default;
      const { jsPDF } = await import('jspdf');

      const canvas = await html2canvas(container, {
        scale: 2,
        useCORS: true,
        logging: false,
      });

      const imgData = canvas.toDataURL('image/png');
      const pdf = new jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' });

      const pageWidth = pdf.internal.pageSize.getWidth();
      const pageHeight = pdf.internal.pageSize.getHeight();
      const imgWidthMm = pageWidth;
      const imgHeightMm = (canvas.height * imgWidthMm) / canvas.width;

      let heightLeft = imgHeightMm;
      let position = 0;

      pdf.addImage(imgData, 'PNG', 0, position, imgWidthMm, imgHeightMm);
      heightLeft -= pageHeight;

      while (heightLeft > 0) {
        position -= pageHeight;
        pdf.addPage();
        pdf.addImage(imgData, 'PNG', 0, position, imgWidthMm, imgHeightMm);
        heightLeft -= pageHeight;
      }

      pdf.save(`${templateTitle}.pdf`);
    } catch (e: any) {
      setError(e.message || String(e));
    } finally {
      setExporting(false);
    }
  };

  return (
    <div>
      <EuiButton
        size="s"
        iconType="exportAction"
        isLoading={exporting}
        onClick={handleExport}
        disabled={exporting}
      >
        Export PDF
      </EuiButton>
      {error && (
        <EuiText size="xs" color="danger" style={{ marginTop: 4 }}>
          <p>{error}</p>
        </EuiText>
      )}
    </div>
  );
};
