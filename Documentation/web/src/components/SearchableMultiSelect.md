# Component: `SearchableMultiSelect`

**Source:** [`web/src/components/SearchableMultiSelect.tsx`](../../../../web/src/components/SearchableMultiSelect.tsx)

Controlled multi-select on Headless UI's `Combobox` (`multiple`). The input filters the options as you type and opens on focus; arrow keys move through matches, Enter toggles one, and Escape closes the list. The list floats in a portal under the input (z-index 1200, so it shows above dialogs) with a check box per option. Selected values show below as removable chips; the query clears after each choice. Props: `label` (accessible name; inside a `Field` the field label names it), `options` (`{ value, label }`), `value`, `onChange`, `disabled`, `placeholder`, and `noOptionsMessage`. Search filters existing options only; it does not create new values.

Used for associated circuit IDs in Administration, circuits and ONPAGE/Fiber contacts in Operational Email, and techs and equipment in Resource Allocation. Operational Email's editable Network Orders/Circuit IDs field and configured-ID paste handling remain available alongside the picker.
