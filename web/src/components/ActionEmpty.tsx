import { isValidElement, type ReactNode } from 'react';
import { Button, Typography } from '@arco-design/web-react';
import { IconEmpty } from '@arco-design/web-react/icon';

export type ActionEmptyButton = {
  label: string;
  onClick: () => void;
  icon?: ReactNode;
};

export type ActionEmptyProps = {
  icon?: ReactNode;
  title?: ReactNode;
  description: ReactNode;
  steps?: string[];
  primaryAction?: ActionEmptyButton | ReactNode;
  secondaryAction?: ActionEmptyButton | ReactNode;
  compact?: boolean;
};

function isActionButton(value: ActionEmptyButton | ReactNode | undefined): value is ActionEmptyButton {
  return Boolean(
    value
    && typeof value === 'object'
    && !isValidElement(value)
    && 'label' in value
    && 'onClick' in value
    && typeof (value as ActionEmptyButton).onClick === 'function',
  );
}

function renderAction(action: ActionEmptyButton | ReactNode | undefined, type: 'primary' | 'outline', compact?: boolean) {
  if (!action) return null;
  if (isActionButton(action)) {
    return (
      <Button
        type={type}
        size={compact ? 'small' : 'default'}
        icon={action.icon}
        onClick={action.onClick}
      >
        {action.label}
      </Button>
    );
  }
  return action;
}

export default function ActionEmpty({
  icon,
  title,
  description,
  steps,
  primaryAction,
  secondaryAction,
  compact = false,
}: ActionEmptyProps) {
  const hasActions = Boolean(primaryAction || secondaryAction);
  return (
    <div className={`action-empty${compact ? ' is-compact' : ''}`} role="status">
      <div className="action-empty-icon" aria-hidden="true">
        {icon ?? <IconEmpty />}
      </div>
      {title && <Typography.Text className="action-empty-title">{title}</Typography.Text>}
      <div className="action-empty-desc">{description}</div>
      {steps && steps.length > 0 && (
        <ol className="action-empty-steps">
          {steps.map((step, index) => (
            <li key={`${index}-${step}`}>
              <span>{index + 1}</span>
              <p>{step}</p>
            </li>
          ))}
        </ol>
      )}
      {hasActions && (
        <div className="action-empty-actions">
          {renderAction(primaryAction, 'primary', compact)}
          {renderAction(secondaryAction, 'outline', compact)}
        </div>
      )}
    </div>
  );
}
