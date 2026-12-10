import { whiteMark as aegisIcon } from '../assets/brandLogos';
export default function BrandLogo({ animated = false, size = 'default', showWordmark = true, subtitle = 'Mobile Static Security Workspace' }: { animated?: boolean; size?: string; showWordmark?: boolean; subtitle?: string }) {
    return (<div className={`brand-lockup brand-lockup--${size}`}>
      <div className={`brand-mark${animated ? ' brand-mark--animated' : ''}`} aria-hidden="true">
        <img src={aegisIcon} alt="" className="brand-mark__img"/>
      </div>

      {showWordmark ? (<div className="brand-lockup__text">
          <div className="brand-lockup__title">Aegis Droid</div>
          <div className="brand-lockup__subtitle">{subtitle}</div>
        </div>) : null}
    </div>);
}
