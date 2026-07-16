import React, { useCallback, useEffect, useRef, useState } from 'react';
import { EuiComboBox, EuiText } from '@elastic/eui';
import type { EuiComboBoxOptionOption } from '@elastic/eui';
import type { IPlatformAdapter } from '../interface';
import type { VizSearchResult } from '../types';

type Option = EuiComboBoxOptionOption<VizSearchResult>;

interface Props {
  adapter: IPlatformAdapter;
  savedObjectId: string;
  savedObjectTitle?: string;
  onChange: (id: string, title: string) => void;
}

export const VizPicker: React.FC<Props> = ({ adapter, savedObjectId, savedObjectTitle, onChange }) => {
  const [options, setOptions] = useState<Option[]>([]);
  const [searchValue, setSearchValue] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const debounceRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const doSearch = useCallback(
    (query: string) => {
      setLoading(true);
      setError(null);
      adapter
        .searchVisualizations(query)
        .then((results) => {
          setOptions(
            results.map((r) => ({
              label: `${r.title} (${r.type})`,
              value: r,
            }))
          );
        })
        .catch((err: Error) => setError(err.message || String(err)))
        .finally(() => setLoading(false));
    },
    [adapter]
  );

  // Load initial results on mount
  useEffect(() => {
    doSearch('');
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const handleSearchChange = (value: string) => {
    setSearchValue(value);
    if (debounceRef.current) clearTimeout(debounceRef.current);
    debounceRef.current = setTimeout(() => doSearch(value), 300);
  };

  const selectedOptions: Option[] = options.filter((o) => o.value?.id === savedObjectId);

  // If the current savedObjectId isn't in search results, show a synthetic placeholder option
  // so the combobox doesn't appear blank when a value is already set
  const displaySelected: Option[] =
    selectedOptions.length > 0
      ? selectedOptions
      : savedObjectId
      ? [{
          label: savedObjectTitle || savedObjectId,
          value: { id: savedObjectId, title: savedObjectTitle || savedObjectId, type: 'visualization' },
        }]
      : [];


  const handleChange = (selected: Option[]) => {
    if (selected.length > 0 && selected[0].value) {
      onChange(selected[0].value.id, selected[0].value.title);
    } else {
      onChange('', '');
    }
  };
  return (
    <div>
      <EuiComboBox
        compressed
        fullWidth
        singleSelection={{ asPlainText: true }}
        placeholder="Search by name..."
        async
        isLoading={loading}
        options={options}
        selectedOptions={displaySelected}
        onSearchChange={handleSearchChange}
        onChange={handleChange}
        isClearable
      />
      {error && (
        <EuiText size="xs" color="danger" style={{ marginTop: 4 }}>
          <p>{error}</p>
        </EuiText>
      )}
    </div>
  );
};
